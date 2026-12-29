// SPDX-License-Identifier: MIT

package cluster

import (
	"bytes"
	"encoding/json"
	"io"
	"testing"

	"github.com/hashicorp/raft"
	mqtt "github.com/upperz-llc/mqtt/v3"
)

func TestPolicyFencesSurviveSnapshot(t *testing.T) {
	f := newTenantFSM(nil)
	apply := func(p NamespacePolicy) any {
		t.Helper()
		body, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		cmd := appendScope(nil, mqtt.NamespaceScope{ID: p.Cell, Generation: uint64(p.Revision)})
		return f.Apply(&raft.Log{Data: append(append(cmd, cmdPolicy), body...)})
	}
	a := PolicyEntry{Scope: mqtt.NamespaceScope{ID: "org_a", Generation: 7}}
	b := PolicyEntry{Scope: mqtt.NamespaceScope{ID: "org_b", Generation: 9}}
	p := NamespacePolicy{PolicyStamp: PolicyStamp{Cell: "cel_test", Revision: 3, Digest: [32]byte{1}}, Entries: []PolicyEntry{a, b}}
	if apply(p) != true {
		t.Fatal("first revision")
	}
	prev := f.state[a.Scope.ID]
	if apply(p) != true || f.state[a.Scope.ID] != prev {
		t.Fatal("replay replaced live state")
	}
	conflict := p
	conflict.Digest[0]++
	if apply(conflict) != ErrNamespaceConflict {
		t.Fatal("conflicting digest accepted")
	}
	next := p
	next.Revision++
	a.Suspended = true
	next.Entries = []PolicyEntry{a}
	if apply(next) != ErrNamespaceConflict || prev.Suspended {
		t.Fatal("partial inventory changed live state")
	}
	next.Entries[0].Limits.MaxClients = 4
	next.Entries[0].Limits.MaxSessions = 6
	next.Entries = append(next.Entries, b)
	if apply(next) != true || !prev.Suspended || prev != f.state[a.Scope.ID] || prev.Limits.MaxClients != 4 || prev.Limits.MaxSessions != 6 {
		t.Fatal("suspension")
	}
	a.Suspended = false
	a.Deleted = true
	next.Revision++
	next.Entries[0] = a
	if apply(next) != true {
		t.Fatal("retirement")
	}
	snap, err := f.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	f = newTenantFSM(nil)
	if err := f.Restore(io.NopCloser(bytes.NewReader(raw))); err != nil {
		t.Fatal(err)
	}
	if f.policy != next.PolicyStamp || apply(next) != true || apply(p) != ErrNamespaceConflict {
		t.Fatal("lost revision fence")
	}
	next.Revision++
	next.Entries[0].Deleted = false
	if apply(next) != ErrNamespaceConflict {
		t.Fatal("reopened retired generation")
	}
	next.Entries[0].Scope.Generation++
	if apply(next) != true {
		t.Fatal("new generation refused")
	}
	next.Revision++
	next.Entries[0] = a
	if apply(next) != ErrNamespaceConflict {
		t.Fatal("retired a replacement with an old tombstone")
	}
}
