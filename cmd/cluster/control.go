// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	mqtt "github.com/upperz-llc/mqtt/v3"
	"github.com/upperz-llc/mqtt/v3/cluster"
	"github.com/upperz-llc/mqtt/v3/packets"
)

// The controller sends a complete revision to each voter over mutual TLS.
// Credentials only live in an immutable local view bound to that revision.
type controlPolicy struct {
	Cell, Region string
	Revision     int64
	Tenants      []controlTenant
}

type controlTenant struct {
	ID, ClusterID                                                                  string
	Generation                                                                     uint64
	MaxSubscriptions, PublishRatePerSecond, TenantPublishRatePerSecond             int
	MonthlyBytesOut, CarryBytes                                                    int64
	Unlimited                                                                      bool
	CarryMonth                                                                     string
	Deleted, Suspended                                                             bool
	MaxClients, MaxSessions, MaxRetainedMessages, MaxRetainedBytes, MaxQueuedBytes uint64
	Credentials                                                                    []verifier
	ACLs                                                                           []struct {
		Username, Action, TopicFilter string
		Priority                      int
	}
}

type verifier struct {
	Username, ClientID string
	PasswordHMAC       []byte
	ExpiresAt          time.Time
}

type accessView struct {
	stamp cluster.PolicyStamp
	users tenantCredentials
	keys  map[string]verifier
}

func (v *accessView) valid(name string) bool {
	k, ok := v.keys[name]
	return ok && (k.ExpiresAt.IsZero() || time.Now().Before(k.ExpiresAt))
}

func (v *accessView) active(node *cluster.Cluster, name string) bool {
	if v == nil || !v.valid(name) {
		return false
	}
	u := v.users[name]
	return u.ns != nil && node.PolicyMatches(v.stamp, u.ns.Scope(), u.tenantDigest)
}

type controlServer struct {
	cell    string
	pepper  []byte
	tls     *tls.Config
	node    *cluster.Cluster
	mu      sync.Mutex
	policy  *tenantPolicy
	handles map[mqtt.NamespaceScope]*managedTenant
	view    atomic.Pointer[accessView]
}

func newControlServer(dir string) (*controlServer, error) {
	tc, err := peerTLS(dir)
	if err != nil {
		return nil, err
	}
	tc.ServerName = ""
	tc.VerifyConnection = func(s tls.ConnectionState) error {
		return s.PeerCertificates[0].VerifyHostname("relay-controller")
	}
	cell, err := os.ReadFile(filepath.Join(dir, "cell"))
	if err != nil || len(cell) == 0 {
		return nil, errors.New("missing managed cell identity")
	}
	pepper, err := os.ReadFile(filepath.Join(dir, "pepper"))
	if err != nil || len(pepper) == 0 {
		return nil, errors.New("missing regional verifier key")
	}
	return &controlServer{tls: tc, cell: string(cell), pepper: pepper, handles: make(map[mqtt.NamespaceScope]*managedTenant)}, nil
}

func (m *controlServer) authenticate(cl *mqtt.Client, pk packets.Packet) (mqtt.NamespaceIdentity, error) {
	v := m.view.Load()
	name := string(pk.Connect.Username)
	if v.active(m.node, name) {
		u := v.users[name]
		mac := hmac.New(sha256.New, m.pepper)
		mac.Write(pk.Connect.Password)
		if (u.ClientID == "" || u.ClientID == cl.ID) && hmac.Equal(mac.Sum(nil), v.keys[name].PasswordHMAC) {
			return mqtt.NamespaceIdentity{Namespace: u.ns, Principal: name}, nil
		}
	}
	return mqtt.NamespaceIdentity{}, packets.ErrBadUsernameOrPassword
}

func (m *controlServer) authorize(id mqtt.NamespaceIdentity, clientID, topic string, write bool) bool {
	v := m.view.Load()
	return v.active(m.node, id.Principal) && v.users.authorize(id, clientID, topic, write)
}

func (doc controlPolicy) compile(digest [32]byte) (*cluster.NamespacePolicy, *accessView, error) {
	p := &cluster.NamespacePolicy{PolicyStamp: cluster.PolicyStamp{Cell: doc.Cell, Revision: doc.Revision, Digest: digest}}
	v := &accessView{stamp: p.PolicyStamp, users: make(tenantCredentials), keys: make(map[string]verifier)}
	invalid := errors.New("invalid tenant policy")
	seen := map[string]bool{}
	for _, t := range doc.Tenants {
		e := cluster.PolicyEntry{Scope: mqtt.NamespaceScope{ID: t.ID, Generation: t.Generation}, Deleted: t.Deleted, Suspended: t.Suspended}
		e.Limits = mqtt.NamespaceLimits{MaxClients: t.MaxClients, MaxSessions: t.MaxSessions, Storage: mqtt.StorageLimits{MaxRetainedMessages: t.MaxRetainedMessages, MaxRetainedBytes: t.MaxRetainedBytes, MaxQueuedBytes: t.MaxQueuedBytes}}
		if !e.Scope.Valid() || seen[t.ID] || t.ClusterID == "" || !e.Limits.Storage.Valid() {
			return nil, nil, invalid
		}
		seen[t.ID] = true
		// Include credentials, ACLs and limits, excluding cell-wide revision
		// and inventory order. Only the digest goes into the Raft command.
		body, err := json.Marshal(t)
		if err != nil {
			return nil, nil, invalid
		}
		e.TenantDigest = sha256.Sum256(body)
		p.Entries = append(p.Entries, e)
		if t.Deleted {
			if t.Suspended || len(t.Credentials)+len(t.ACLs) != 0 {
				return nil, nil, invalid
			}
			continue
		}
		if _, err := time.Parse("2006-01", t.CarryMonth); err != nil || t.CarryBytes < 0 || t.MonthlyBytesOut < 0 || (t.MonthlyBytesOut == 0) != t.Unlimited || t.MaxSubscriptions <= 0 || t.PublishRatePerSecond <= 0 || t.TenantPublishRatePerSecond <= 0 {
			return nil, nil, invalid
		}
		if t.MaxSessions == 0 || t.MaxClients == 0 || t.MaxRetainedMessages == 0 || t.MaxRetainedBytes == 0 || t.MaxQueuedBytes == 0 {
			return nil, nil, invalid
		}
		local := make(tenantCredentials)
		for _, k := range t.Credentials {
			if k.Username == "" || len(k.PasswordHMAC) != sha256.Size || v.users[k.Username] != nil {
				return nil, nil, invalid
			}
			u := &tenantUser{Username: k.Username, tenantDigest: e.TenantDigest}
			if k.ClientID != "*" {
				u.ClientID = k.ClientID
			}
			local[k.Username] = u
			v.users[k.Username] = u
			if !t.Suspended {
				v.keys[k.Username] = k
			}
		}
		for _, r := range t.ACLs {
			if !mqtt.IsValidFilter(r.TopicFilter, false) || mqtt.IsSharedFilter(r.TopicFilter) || r.Action != "pub" && r.Action != "sub" && r.Action != "both" || r.Username != "" && local[r.Username] == nil {
				return nil, nil, invalid
			}
			for name, u := range local {
				if r.Username != "" && r.Username != name {
					continue
				}
				if r.Action != "sub" {
					u.Write = append(u.Write, r.TopicFilter)
				}
				if r.Action != "pub" {
					u.Read = append(u.Read, r.TopicFilter)
				}
			}
		}
	}
	return p, v, nil
}

func (m *controlServer) install(ctx context.Context, doc controlPolicy, p *cluster.NamespacePolicy, v *accessView) error {
	if err := m.node.ApplyPolicy(ctx, *p); err != nil {
		return err
	}
	for i, e := range p.Entries {
		if e.Deleted {
			continue
		}
		ns, err := m.bind(ctx, e, doc.Tenants[i], p.Revision)
		if err != nil {
			return err
		}
		for _, k := range doc.Tenants[i].Credentials {
			v.users[k.Username].ns = ns
		}
	}
	m.view.Store(v)
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		err := m.node.CheckPolicy(ctx, *p, func(id mqtt.NamespaceIdentity) bool {
			return v.valid(id.Principal) && v.users[id.Principal].ns == id.Namespace
		})
		if err == nil {
			return nil
		}
		if !errors.Is(err, cluster.ErrNamespaceUnavailable) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (m *controlServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut || r.URL.Path != "/v1/policy" {
		http.NotFound(w, r)
		return
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<20))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	var doc controlPolicy
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&doc) != nil || d.Decode(new(any)) != io.EOF || doc.Cell != m.cell || doc.Region == "" || doc.Revision < 1 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	p, v, err := doc.compile(sha256.Sum256(b))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	if err = m.install(ctx, doc, p, v); err != nil {
		if errors.Is(err, cluster.ErrNamespaceConflict) {
			w.WriteHeader(http.StatusConflict)
		} else {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		return
	}
	reports, err := m.usage(ctx, doc, p)
	if err != nil || m.node.CurrentPolicy() != p.PolicyStamp {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Name, Cell string
		Revision   int64
		Metered    bool
		Usage      []usageReport
	}{m.node.Name(), p.Cell, p.Revision, true, reports})
}
