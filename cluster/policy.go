// SPDX-License-Identifier: MIT

package cluster

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"time"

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
		s := tenantStatus(e)
		if t := f.state[s.Scope.ID]; t != nil && t.Scope == s.Scope && !s.Deleted {
			t.Suspended = s.Suspended
			t.Limits = s.Limits
		} else {
			f.state[s.Scope.ID] = f.record(s)
		}
	}
	f.policy = p.PolicyStamp
	return true
}

func (c *Cluster) CurrentPolicy() PolicyStamp {
	c.tenants.mu.RLock()
	defer c.tenants.mu.RUnlock()
	return c.tenants.policy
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
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		current := c.CurrentPolicy()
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
		case <-ticker.C:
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
