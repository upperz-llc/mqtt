// SPDX-License-Identifier: MIT

package cluster

import (
	"bytes"
	"encoding/json"
	"io"
	"testing"

	"github.com/hashicorp/raft"
	"github.com/stretchr/testify/require"
	mqtt "github.com/upperz-llc/mqtt/v3"
)

func TestPolicyMatchesAcrossRevisions(t *testing.T) {
	f := newTenantFSM(nil)
	c := &Cluster{clusterCore: &clusterCore{tenants: f}}
	a := PolicyEntry{Scope: alpha, TenantDigest: [32]byte{1}}
	b := PolicyEntry{Scope: beta, TenantDigest: [32]byte{2}}
	p := NamespacePolicy{PolicyStamp: PolicyStamp{Revision: 1, Digest: [32]byte{1}}}
	commit := func() {
		t.Helper()
		p.Entries = []PolicyEntry{a, b}
		f.mu.Lock()
		defer f.mu.Unlock()
		require.Equal(t, true, f.applyPolicy(p))
	}
	commit()
	old, changed := f.watchPolicy()
	commit()
	select {
	case <-changed:
		t.Fatal("replay signalled a policy change")
	default:
	}
	p.Revision++
	p.Digest[0]++
	b.TenantDigest[0]++
	commit()
	select {
	case <-changed:
	default:
		t.Fatal("missed policy change")
	}
	require.True(t, c.PolicyMatches(old, alpha, a.TenantDigest))
	require.False(t, c.PolicyMatches(old, beta, [32]byte{2}))
	require.False(t, c.PolicyMatches(old, alpha, [32]byte{}))
	for _, stamp := range []PolicyStamp{
		{Revision: 0, Digest: old.Digest},
		{Revision: p.Revision, Digest: old.Digest},
		{Revision: p.Revision + 1, Digest: old.Digest},
	} {
		require.False(t, c.PolicyMatches(stamp, alpha, a.TenantDigest))
	}

	// An install might update limits before failing to publish its view.
	// Returning to the same digest does not make the original view safe.
	p.Revision++
	b.TenantDigest[0]--
	commit()
	require.False(t, c.PolicyMatches(old, beta, b.TenantDigest))
	require.True(t, c.PolicyMatches(old, alpha, a.TenantDigest))

	// A v1 snapshot carries only the policy stamp. Never inherit a
	// pre-restore fingerprint, even when restoring into an existing FSM.
	_, changed = f.watchPolicy()
	snapshot, err := f.Snapshot()
	require.NoError(t, err)
	raw, err := json.Marshal(snapshot)
	require.NoError(t, err)
	require.NoError(t, f.Restore(io.NopCloser(bytes.NewReader(raw))))
	select {
	case <-changed:
	default:
		t.Fatal("restore did not notify waiters")
	}
	require.True(t, c.PolicyMatches(p.PolicyStamp, alpha, a.TenantDigest))
	require.False(t, c.PolicyMatches(old, alpha, a.TenantDigest))

	restored := p.PolicyStamp
	p.Revision++
	commit()
	require.True(t, c.PolicyMatches(restored, alpha, a.TenantDigest))
	p.Revision++
	a.Suspended = true
	commit()
	require.False(t, c.PolicyMatches(restored, alpha, a.TenantDigest))
	p.Revision++
	a.Suspended, a.Deleted = false, true
	commit()
	require.False(t, c.PolicyMatches(p.PolicyStamp, alpha, a.TenantDigest))
	retired := p.PolicyStamp
	p.Revision++
	a.Deleted = false
	a.Scope.Generation++
	commit()
	require.False(t, c.PolicyMatches(retired, alpha, a.TenantDigest))
	require.True(t, c.PolicyMatches(p.PolicyStamp, a.Scope, a.TenantDigest))
}

func TestPolicyFencesSurviveSnapshot(t *testing.T) {
	f := newTenantFSM(nil)
	applyAt := func(scope string, p NamespacePolicy) any {
		t.Helper()
		body, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		cmd := appendScope(nil, mqtt.NamespaceScope{ID: scope, Generation: uint64(p.Revision)})
		return f.Apply(&raft.Log{Data: append(append(cmd, cmdPolicy), body...)})
	}
	apply := func(p NamespacePolicy) any { return applyAt(managedControllerScope, p) }
	a := PolicyEntry{Scope: mqtt.NamespaceScope{ID: "org_a", Generation: 7}}
	b := PolicyEntry{Scope: mqtt.NamespaceScope{ID: "org_b", Generation: 9}}
	p := NamespacePolicy{PolicyStamp: PolicyStamp{Revision: 3, Digest: [32]byte{1}}, Entries: []PolicyEntry{a, b}}
	if applyAt("cel_test", p) != ErrMalformedFrame {
		t.Fatal("accepted a legacy deployment-scoped policy command")
	}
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
	require.NotContains(t, string(raw), `"Cell"`)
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

func TestPolicyRefusesLegacyState(t *testing.T) {
	f := newTenantFSM(nil)
	scope := mqtt.NamespaceScope{ID: "legacy", Generation: 1}
	f.state[scope.ID] = f.record(tenantStatus{Scope: scope})
	p := NamespacePolicy{
		PolicyStamp: PolicyStamp{Revision: 1, Digest: [32]byte{1}},
		Entries:     []PolicyEntry{{Scope: scope, TenantDigest: [32]byte{2}}},
	}
	if f.applyPolicy(p) != ErrNamespaceConflict {
		t.Fatal("managed policy replaced state without a policy stamp")
	}
}
