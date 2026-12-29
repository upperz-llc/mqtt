// SPDX-License-Identifier: MIT

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"
)

func TestManagedAccessView(t *testing.T) {
	var p controlPolicy
	raw := []byte(`{"Cell":"cel_a","Region":"us-east","Revision":5,"Tenants":[{"ID":"org_a","ClusterID":"clu_a","Generation":4,"MaxSubscriptions":100,"PublishRatePerSecond":50,"TenantPublishRatePerSecond":500,"CarryMonth":"2026-12","MonthlyBytesOut":1000000000,"MaxClients":100,"MaxSessions":200,"MaxRetainedMessages":1000,"MaxRetainedBytes":10485760,"MaxQueuedBytes":16777216,"ACLs":[{"Username":"alice","Action":"sub","TopicFilter":"demo/+"},{"Username":"","Action":"pub","TopicFilter":"out/#"}]}]}`)
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, []byte("test key"))
	mac.Write([]byte("test password"))
	a := &p.Tenants[0]
	a.Credentials = []verifier{{Username: "alice", ClientID: "pinned", PasswordHMAC: mac.Sum(nil)}, {Username: "bob", ClientID: "*", PasswordHMAC: mac.Sum(nil), ExpiresAt: time.Now().Add(-time.Minute)}}
	sum := sha256.Sum256(raw)
	command, v, err := p.compile(sum)
	if err != nil {
		t.Fatal(err)
	}
	if command.Entries[0].Scope.ID != "org_a" || !v.valid("alice") || v.valid("bob") || v.valid("unknown") {
		t.Fatal("credential lifetime or identity")
	}
	if v.users["alice"].ClientID != "pinned" || len(v.users["alice"].Read) != 1 || len(v.users["bob"].Read) != 0 || len(v.users["bob"].Write) != 1 {
		t.Fatal("incorrect ACL scope")
	}
	a.MonthlyBytesOut = 0
	if _, _, err := p.compile(sum); err == nil {
		t.Fatal("accepted missing budget without explicit unlimited grant")
	}
	a.Unlimited = true
	a.Suspended = true
	_, paused, err := p.compile(sum)
	if err != nil || paused.valid("alice") || !v.valid("alice") {
		t.Fatal("suspension changed previous view")
	}
	a.Credentials[1].Username = "alice"
	if _, _, err = p.compile(sum); err == nil {
		t.Fatal("duplicate principal accepted")
	}
}

func TestManagedBudgetRollover(t *testing.T) {
	b := budget{revision: 9, month: "2026-12", limit: 100, carry: 80}
	end := time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC)
	if a := b.allowance(end); a.Revision != 9 || a.BytesOutLimit != 20 || a.Unlimited {
		t.Fatal("did not deduct previous generation's usage")
	}
	b.carry = 110
	if a := b.allowance(end); a.BytesOutLimit != 0 || a.Unlimited {
		t.Fatal("exhausted month should deny new publishes")
	}
	if a := b.allowance(end.Add(time.Second)); a.BytesOutLimit != 100 || a.Unlimited {
		t.Fatal("stale carry applied after UTC rollover")
	}
	b.unlimited = true
	b.limit = 0
	if !b.allowance(end).Unlimited {
		t.Fatal("upgraded account is still capped")
	}
}
