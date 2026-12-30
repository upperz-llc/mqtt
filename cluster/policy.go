// SPDX-License-Identifier: MIT

package cluster

import (
	"context"
	"encoding/json"
	"sync/atomic"

	"github.com/hashicorp/raft"
	mqtt "github.com/upperz-llc/mqtt/v3"
)

// PolicyStamp binds local credentials and authorization to a committed revision.
// Only the digest and namespace metadata are replicated, never credentials.
type PolicyStamp struct {
	Cell     string
	Revision int64
	Digest   [32]byte
}

type PolicyEntry struct {
	Scope              mqtt.NamespaceScope
	Limits             mqtt.NamespaceLimits
	Suspended, Deleted bool
	TenantDigest       [32]byte
}

type NamespacePolicy struct {
	PolicyStamp
	Entries []PolicyEntry
}

// Called under the FSM lock. Validate the entire inventory before changing any
// registry. Deletion requires an explicit tombstone, even for an empty policy.
func (f *tenantFSM) applyPolicy(p NamespacePolicy) any {
	if p.Cell == "" || p.Revision < 1 || p.Digest == [32]byte{} {
		return ErrMalformedFrame
	}
	if p.PolicyStamp == f.policy {
		return true
	}
	if p.Revision <= f.policy.Revision || f.policy.Cell != "" && p.Cell != f.policy.Cell || f.policy.Cell == "" && len(f.state) != 0 {
		return ErrNamespaceConflict
	}
	seen := make(map[string]bool, len(p.Entries))
	for _, e := range p.Entries {
		id := e.Scope.ID
		if !e.Scope.Valid() || !e.Limits.Storage.Valid() || seen[id] || e.Deleted && e.Suspended {
			return ErrMalformedFrame
		}
		seen[id] = true
		if t := f.state[id]; t != nil {
			if t.Scope != e.Scope {
				if !t.Deleted || t.Scope.Generation >= e.Scope.Generation {
					return ErrNamespaceConflict
				}
			} else if !e.Deleted && (t.Deleted ||
				t.Limits.Storage.RetainedLimited() != e.Limits.Storage.RetainedLimited() ||
				(t.Limits.Storage.MaxQueuedBytes == 0) != (e.Limits.Storage.MaxQueuedBytes == 0)) {
				return ErrNamespaceConflict
			}
		}
	}
	for id, t := range f.state {
		if !t.Deleted && !seen[id] {
			return ErrNamespaceConflict
		}
	}
	for _, e := range p.Entries {
		s := tenantStatus{Scope: e.Scope, Limits: e.Limits, Suspended: e.Suspended, Deleted: e.Deleted}
		t := f.state[s.Scope.ID]
		if t == nil || t.Scope != s.Scope || s.Deleted {
			t = f.record(s)
			f.state[s.Scope.ID] = t
		}
		t.tenantStatus = s
		if t.tenantDigest != e.TenantDigest {
			// Compare against the immediately preceding view even if its
			// digest was absent (legacy leader or snapshot). Never skip an
			// intervening change: a failed install may have updated limits
			// before publishing its view, even if the policy later reverts.
			t.minViewRevision = f.policy.Revision
			t.tenantDigest = e.TenantDigest
		}
	}
	f.setPolicy(p.PolicyStamp)
	return true
}

// Called under the FSM write lock after applying an inventory or snapshot.
func (f *tenantFSM) setPolicy(stamp PolicyStamp) {
	f.policy = stamp
	close(f.policyChanged)
	f.policyChanged = make(chan struct{})
}

func (f *tenantFSM) watchPolicy() (PolicyStamp, <-chan struct{}) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.policy, f.policyChanged
}

func (c *Cluster) CurrentPolicy() PolicyStamp {
	stamp, _ := c.tenants.watchPolicy()
	return stamp
}

// PolicyMatches allows an older local view only for an unchanged, active
// tenant. Read both fences under one lock so a concurrent revocation cannot
// mix revisions. Legacy commands and restored snapshots lack tenant digests
// and require an exact cell stamp until the next policy commit.
func (c *Cluster) PolicyMatches(view PolicyStamp, scope mqtt.NamespaceScope, digest [32]byte) bool {
	f := c.tenants
	f.mu.RLock()
	defer f.mu.RUnlock()
	if view.Revision < 1 || view.Cell != f.policy.Cell {
		return false
	}
	t := f.state[scope.ID]
	if t == nil || t.Scope != scope || t.Suspended || t.Deleted {
		return false
	}
	return view == f.policy ||
		view.Revision >= t.minViewRevision && view.Revision < f.policy.Revision &&
			digest != [32]byte{} && digest == t.tenantDigest
}

// ApplyPolicy is called concurrently on all voters. Only the leader proposes
// the command. Followers wait until the same digest has replayed locally.
func (c *Cluster) ApplyPolicy(ctx context.Context, p NamespacePolicy) error {
	if c.tenants == nil || c.namespace != nil {
		return ErrNamespaceUnavailable
	}
	if err := c.checkRegistryReady(ctx); err != nil {
		return err
	}
	for {
		current, changed := c.tenants.watchPolicy()
		if current == p.PolicyStamp && current.Revision > 0 {
			return nil
		}
		if current.Revision >= p.Revision || current.Cell != "" && current.Cell != p.Cell {
			return ErrNamespaceConflict
		}
		if c.raft.State() == raft.Leader {
			b, err := json.Marshal(p)
			if err != nil {
				return err
			}
			cmd := appendScope(nil, mqtt.NamespaceScope{ID: p.Cell, Generation: uint64(p.Revision)})
			future := c.raft.Apply(append(append(cmd, cmdPolicy), b...), c.opts.ClaimTimeout)
			if err := future.Error(); err != nil {
				return err
			}
			if err, ok := future.Response().(error); ok {
				return err
			}
			if future.Response() != true {
				return ErrNamespaceConflict
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		case <-c.raft.LeaderCh():
		case <-c.done:
			return ErrNamespaceUnavailable
		}
	}
}

// CheckPolicy waits for local enforcement, including removal of live sessions.
// A restart can leave a replicated tombstone without a local view to purge.
func (c *Cluster) CheckPolicy(ctx context.Context, p NamespacePolicy, allowed func(mqtt.NamespaceIdentity) bool) error {
	if c.CurrentPolicy() != p.PolicyStamp {
		return ErrNamespaceConflict
	}
	for _, e := range p.Entries {
		switch {
		case e.Deleted:
			if !c.observed(e.Scope, cmdRetire) {
				return ErrNamespaceUnavailable
			}
			if c.opts.StateStore != nil {
				if err := c.opts.StateStore.purge(ctx, e.Scope); err != nil {
					return err
				}
			}
		case e.Suspended:
			if !c.observed(e.Scope, cmdSuspend) {
				return ErrNamespaceUnavailable
			}
		default:
			v := c.partition(e.Scope)
			if v == nil || !v.ready.Load() {
				return ErrNamespaceUnavailable
			}
			closing := false
			for _, cl := range v.server.Clients.GetAll() {
				if !cl.Net.Inline && !cl.Closed() && !allowed(cl.Identity()) {
					atomic.StoreUint32(&cl.Properties.Will.Flag, 0)
					_ = cl.Net.Conn.Close()
					closing = true
				}
			}
			if closing {
				return ErrNamespaceUnavailable
			}
		}
	}
	return c.CheckReady(ctx)
}
