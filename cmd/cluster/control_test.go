// SPDX-License-Identifier: MIT

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	mqtt "github.com/upperz-llc/mqtt/v3"
	"github.com/upperz-llc/mqtt/v3/cluster"
	"github.com/upperz-llc/mqtt/v3/packets"
)

func managedTestPolicy(t *testing.T) controlPolicy {
	t.Helper()
	var p controlPolicy
	raw := []byte(`{"Region":"us-east","Revision":5,"Tenants":[{"ID":"org_a","ClusterID":"clu_a","Generation":4,"MaxSubscriptions":100,"PublishRatePerSecond":50,"TenantPublishRatePerSecond":500,"CarryMonth":"2026-12","MonthlyBytesOut":1000000000,"MaxClients":100,"MaxSessions":200,"MaxRetainedMessages":1000,"MaxRetainedBytes":10485760,"MaxQueuedBytes":16777216,"ACLs":[{"Username":"alice","Action":"sub","TopicFilter":"demo/+"},{"Username":"","Action":"pub","TopicFilter":"out/#"}]}]}`)
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, []byte("test key"))
	mac.Write([]byte("test password"))
	a := &p.Tenants[0]
	a.Credentials = []verifier{{Username: "alice", ClientID: "pinned", PasswordHMAC: mac.Sum(nil)}, {Username: "bob", ClientID: "*", PasswordHMAC: mac.Sum(nil), ExpiresAt: time.Now().Add(-time.Minute)}}
	return p
}

func TestManagedPolicyRejectsCell(t *testing.T) {
	d := json.NewDecoder(strings.NewReader(`{"Cell":"cel_a","Region":"us-east","Revision":5,"Tenants":[]}`))
	d.DisallowUnknownFields()
	require.Error(t, d.Decode(new(controlPolicy)), "removed deployment identity must be rejected")

	var doc controlPolicy
	d = json.NewDecoder(strings.NewReader(`{"Region":"us-east","Revision":5,"Tenants":[]}`))
	d.DisallowUnknownFields()
	require.NoError(t, d.Decode(&doc))
	require.Equal(t, "us-east", doc.Region)
	require.EqualValues(t, 5, doc.Revision)
}

func TestManagedReceiptHasNoCell(t *testing.T) {
	raw, err := json.Marshal(controlReceipt{Name: "broker-0", Revision: 5, Metered: true})
	require.NoError(t, err)
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &fields))
	for _, key := range []string{"Name", "Revision", "Metered", "Usage"} {
		require.Contains(t, fields, key)
	}
	require.NotContains(t, fields, "Cell")
}

func TestControlServerDoesNotReadCellFile(t *testing.T) {
	dir := t.TempDir()
	writeCert(t, filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), "relay-controller")
	ca, err := os.ReadFile(filepath.Join(dir, "tls.crt"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "ca.crt"), ca, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "pepper"), []byte("test pepper"), 0o600))
	m, err := newControlServer(dir)
	require.NoError(t, err)
	require.Equal(t, []byte("test pepper"), m.pepper)
}

func TestManagedAccessView(t *testing.T) {
	p := managedTestPolicy(t)
	a := &p.Tenants[0]
	raw, err := json.Marshal(p)
	require.NoError(t, err)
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

func TestManagedAccessDuringPolicyInstall(t *testing.T) {
	m := &controlServer{pepper: []byte("test key")}
	s := mqtt.New(&mqtt.Options{AuthenticateNamespace: m.authenticate, InlineClient: true})
	opts, err := clusterOptions(t.Context(), singleNodeConfig(t), s.Log)
	require.NoError(t, err)
	m.node, err = cluster.New(s, opts)
	require.NoError(t, err)
	require.NoError(t, s.AddHook(m.node, nil))
	t.Cleanup(func() { _ = s.Close() })
	require.NoError(t, m.node.Start())
	require.NoError(t, s.Serve())
	require.Eventually(t, func() bool { return m.node.CheckReady(t.Context()) == nil }, 10*time.Second, 25*time.Millisecond)

	doc := managedTestPolicy(t)
	b := managedTestPolicy(t).Tenants[0]
	b.ID, b.ClusterID = "org_b", "clu_b"
	b.Credentials = b.Credentials[:1]
	b.Credentials[0].Username, b.ACLs[0].Username = "carol", ""
	doc.Tenants = append(doc.Tenants, b)
	commit := func() *accessView {
		t.Helper()
		raw, err := json.Marshal(doc)
		require.NoError(t, err)
		p, v, err := doc.compile(sha256.Sum256(raw))
		require.NoError(t, err)
		require.NoError(t, m.node.ApplyPolicy(t.Context(), *p))
		return v
	}
	first := commit()
	// Only the namespace handles are needed to exercise authentication
	// and ACL callbacks. Leave persistent storage disabled in this test.
	for _, tenant := range doc.Tenants {
		ns, err := s.RegisterNamespaceScope(mqtt.NamespaceScope{ID: tenant.ID, Generation: tenant.Generation}, m.authorize, mqtt.NamespaceLimits{})
		require.NoError(t, err)
		for _, k := range tenant.Credentials {
			first.users[k.Username].ns = ns
		}
	}
	m.view.Store(first)
	login := func(name string) (mqtt.NamespaceIdentity, error) {
		return m.authenticate(&mqtt.Client{ID: "pinned"}, packets.Packet{Connect: packets.ConnectParams{
			Username: []byte(name), Password: []byte("test password"),
		}})
	}
	alice, err := login("alice")
	require.NoError(t, err)
	carol, err := login("carol")
	require.NoError(t, err)
	require.True(t, m.authorize(carol, "pinned", "demo/1", false))

	// Commit an ACL change but deliberately hold back the local view. This
	// models a follower waiting for the controller without relying on timing.
	doc.Revision++
	doc.Tenants[1].ACLs[0].TopicFilter = "new/+"
	next := commit()
	_, err = login("alice")
	require.NoError(t, err)
	require.True(t, m.authorize(alice, "pinned", "out/1", true))
	require.True(t, m.authorize(alice, "pinned", "demo/1", false))
	require.False(t, m.authorize(alice, "other", "demo/1", false))
	require.False(t, m.authorize(alice, "pinned", "demo/1", true))
	_, err = login("carol")
	require.Error(t, err)
	require.False(t, m.authorize(carol, "pinned", "demo/1", false))
	require.False(t, m.authorize(carol, "pinned", "new/1", false))
	for name, u := range next.users {
		u.ns = first.users[name].ns
	}
	m.view.Store(next)
	require.False(t, m.authorize(carol, "pinned", "demo/1", false))
	require.True(t, m.authorize(carol, "pinned", "new/1", false))

	doc.Revision++
	doc.Tenants[1].Credentials = nil
	commit()
	_, err = login("carol")
	require.Error(t, err)
	require.False(t, m.authorize(carol, "pinned", "new/1", false))
	require.True(t, m.authorize(alice, "pinned", "out/1", true))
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
