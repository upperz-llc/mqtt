// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"sync/atomic"
	"time"

	mqtt "github.com/upperz-llc/mqtt/v3"
	"github.com/upperz-llc/mqtt/v3/cluster"
	"github.com/upperz-llc/mqtt/v3/hooks/tenant"
)

// A meter lives for the full namespace generation. Replacing it on every
// policy replay would reset rate buckets and lose unsynchronized deltas.
type managedTenant struct {
	ns      *mqtt.Namespace
	hook    *tenant.Hook
	workers tenantWorkers
	budget  atomic.Pointer[budget]
}

type budget struct {
	revision, limit, carry int64
	month                  string
	unlimited              bool
}

func (b *budget) allowance(at time.Time) *tenant.Allowance {
	a := monthlyAllowance(at, b.limit)
	a.Revision = b.revision
	a.Unlimited = b.unlimited
	if a.PeriodStart.Format("2006-01") == b.month {
		a.BytesOutLimit = max(int64(0), b.limit-b.carry)
	}
	return a
}

func (m *controlServer) bind(ctx context.Context, e cluster.PolicyEntry, t controlTenant, revision int64) (*mqtt.Namespace, error) {
	p := m.policy
	b := &budget{revision: revision, month: t.CarryMonth, limit: t.MonthlyBytesOut, carry: t.CarryBytes, unlimited: t.Unlimited}
	if local := p.Usage.MonthlyBytesOut; local != nil && (b.unlimited || *local < b.limit) {
		b.limit, b.unlimited = *local, false
	}
	if current := m.handles[e.Scope]; current != nil {
		if current.budget.Load().revision != revision {
			if err := current.ns.UpdateLimits(e.Limits); err != nil {
				return nil, err
			}
			if err := current.hook.SetRates(t.MaxSubscriptions, t.PublishRatePerSecond, t.TenantPublishRatePerSecond); err != nil {
				return nil, err
			}
			if err := current.hook.SetAllowance(*b.allowance(time.Now())); err != nil {
				return nil, err
			}
			current.budget.Store(b)
		}
		return current.ns, nil
	}
	opts := p.opts
	opts.PublishRatePerSecond = t.PublishRatePerSecond
	opts.TenantPublishRatePerSecond = t.TenantPublishRatePerSecond
	opts.MaxSubscriptions = t.MaxSubscriptions
	opts.Allowance = b.allowance(time.Now())
	hook, err := tenant.New(e.Scope, opts)
	if err != nil {
		return nil, err
	}
	live := &managedTenant{hook: hook}
	live.budget.Store(b)
	live.workers = tenantWorkers{
		hooks: []*tenant.Hook{hook}, logger: p.workers.logger, interval: p.workers.interval, timeout: p.workers.timeout,
		budget: func(at time.Time) *tenant.Allowance { return live.budget.Load().allowance(at) },
	}
	// Load the existing shared balance before making the identity available.
	if err = live.workers.start(ctx, true); err != nil {
		return nil, err
	}
	live.ns, err = m.node.NamespaceServer().RegisterNamespaceWithHook(e.Scope, m.authorize, e.Limits, hook)
	if err != nil {
		live.workers.stop()
		return nil, err
	}
	m.handles[e.Scope] = live
	return live.ns, nil
}

// Match Relay's counter names without coupling the embedded hook to its wire format.
type meterTotals struct {
	PublishIn   int64 `json:"publish_in"`
	PublishOut  int64 `json:"publish_out"`
	BytesIn     int64 `json:"bytes_in"`
	BytesOut    int64 `json:"bytes_out"`
	Dropped     int64 `json:"dropped"`
	Rejected    int64 `json:"rejected"`
	ConnSeconds int64 `json:"conn_seconds"`
}

type usageReport struct {
	ClusterID    string
	Generation   uint64
	LastClientAt time.Time
	Months       map[string]meterTotals
}

// Called after local enforcement, including all disconnects for a retirement.
// A voter recovering without a handle can still read the shared ledger. The
// final observation across the three voters includes every completed flush.
func (m *controlServer) usage(ctx context.Context, doc controlPolicy, p *cluster.NamespacePolicy) ([]usageReport, error) {
	now := time.Now().UTC()
	start := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	out := make([]usageReport, len(p.Entries))
	for i, e := range p.Entries {
		r := usageReport{ClusterID: doc.Tenants[i].ClusterID, Generation: e.Scope.Generation, Months: make(map[string]meterTotals)}
		if live := m.handles[e.Scope]; live != nil {
			if e.Deleted {
				live.workers.stop()
			}
			if err := live.workers.syncUsage(ctx, live.hook); err != nil {
				return nil, err
			}
			r.LastClientAt, _ = live.hook.Activity()
			if e.Deleted {
				delete(m.handles, e.Scope)
			}
		}
		// Three UTC months fit within the ledger's 93-day retention.
		for offset := range 3 {
			month := start.AddDate(0, -offset, 0)
			totals, err := m.policy.opts.Ledger.Totals(ctx, e.Scope, month)
			if err != nil {
				return nil, err
			}
			r.Months[month.Format("2006-01")] = meterTotals(totals)
		}
		out[i] = r
	}
	return out, nil
}

func (m *controlServer) stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, live := range m.handles {
		live.workers.stop()
	}
}
