// Copyright (c) 2015-2026 MinIO, Inc.
//
// This file is part of MinIO Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

// Package tenantcache provides a tenant-isolated, in-memory metadata cache
// intended to be called directly by the storage service.
//
// Every cached entry lives in a per-tenant namespace. Callers resolve a
// validated tenant identifier into an opaque token once and then use the
// token for all cache operations. Isolation is structural: a token points at
// exactly one tenant namespace, so entries of one tenant can never be
// returned to another tenant — including when both tenants cache objects
// under identical names, and when a caller switches tenants between requests.
//
// The cache enforces a hard upper bound on the number of keys. Malformed or
// forged tenant identifiers, insertions beyond capacity and tenant registry
// overflows are rejected with typed errors and counted in Stats, so every
// rejection is observable. All methods are safe for concurrent use.
//
// The read (hit) path is lock-free: readers load an immutable snapshot of the
// tenant namespace, which keeps hit cost at or below a plain
// map+RWMutex cache. Writes clone the tenant namespace (copy-on-write), so
// Set/Delete cost O(keys of that tenant); the cache is meant for read-heavy
// metadata workloads.
//
// Typical usage from the storage service hot path:
//
//	c := tenantcache.New[ObjectMeta](tenantcache.Options{MaxKeys: 1 << 20})
//	t, err := c.ResolveTenant(tenantID) // resolve once per tenant, reuse the token
//	if err != nil { ... }               // invalid/forged id, already counted
//	if v, ok := c.Get(t, objectName); ok { ... }
//	err = c.Set(t, objectName, meta, 0) // 0 => DefaultTTL
package tenantcache

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

// Errors returned by the cache. All rejections are also counted in Stats.
var (
	// ErrInvalidTenant is returned when a tenant identifier is empty,
	// malformed, overlong, otherwise fails validation, or when a token
	// belonging to a different cache is used.
	ErrInvalidTenant = errors.New("tenantcache: invalid tenant identifier")

	// ErrCacheFull is returned when inserting a new key would exceed MaxKeys.
	ErrCacheFull = errors.New("tenantcache: cache key table is full")

	// ErrTooManyTenants is returned when resolving a new tenant would exceed
	// MaxTenants.
	ErrTooManyTenants = errors.New("tenantcache: tenant registry is full")
)

// Default limits applied when Options leaves them unset.
const (
	DefaultMaxKeys    = 1 << 20
	DefaultMaxTenants = 4096
)

// Options configures a Cache.
type Options struct {
	// MaxKeys is the hard upper bound on the number of cached keys across
	// all tenants. Insertions beyond the cap are rejected with ErrCacheFull.
	// Defaults to DefaultMaxKeys.
	MaxKeys int

	// MaxTenants is the hard upper bound on the tenant registry.
	// Resolving further tenants is rejected with ErrTooManyTenants.
	// Defaults to DefaultMaxTenants.
	MaxTenants int

	// DefaultTTL is applied to entries stored with a zero TTL.
	// Zero means entries never expire.
	DefaultTTL time.Duration

	// Validator, if non-nil, decides whether a tenant identifier is
	// acceptable. When nil, ValidateTenantID is used.
	Validator func(tenantID string) error
}

// Tenant is an opaque, validated tenant handle. Tokens are obtained from
// ResolveTenant and are cheap to reuse. A token is bound to one tenant
// namespace of one cache; a forged or guessed tenant string can never alias
// another tenant's entries.
type Tenant[V any] struct {
	label string
	ns    *namespace[V]
}

// String returns the validated tenant identifier the token was resolved from.
func (t *Tenant[V]) String() string {
	if t == nil {
		return ""
	}
	return t.label
}

// namespace holds one tenant's key table. Readers load an immutable snapshot
// via snap; writers serialize on mu, clone the map and swap the snapshot.
type namespace[V any] struct {
	owner *Cache[V]
	mu    sync.Mutex
	snap  atomic.Pointer[map[string]entry[V]]
}

// Stats is a point-in-time snapshot of cache counters.
type Stats struct {
	// Keys is the current number of cached keys (never exceeds MaxKeys).
	Keys int64
	// Tenants is the current number of resolved tenants.
	Tenants int64

	Hits   int64 // successful Get calls
	Misses int64 // Get calls that found no live entry
	Sets   int64 // successful Set calls

	Expired int64 // entries lazily removed because their TTL elapsed
	Purged  int64 // entries removed by PurgeTenant

	// RejectedInvalidTenant counts rejected forged/malformed tenant ids and
	// foreign tokens.
	RejectedInvalidTenant int64
	// RejectedCacheFull counts Set calls rejected because MaxKeys was reached.
	RejectedCacheFull int64
	// RejectedTenantLimit counts ResolveTenant calls rejected by MaxTenants.
	RejectedTenantLimit int64
}

type metrics struct {
	hits        atomic.Int64
	misses      atomic.Int64
	sets        atomic.Int64
	expired     atomic.Int64
	purged      atomic.Int64
	rejTenant   atomic.Int64
	rejFull     atomic.Int64
	rejTenLimit atomic.Int64
}

type entry[V any] struct {
	val       V
	expiresAt int64 // unix nano; 0 means never expires
}

// Cache is a tenant-isolated metadata cache with a hard key cap.
// The zero value is not usable; construct with New.
type Cache[V any] struct {
	regMu   sync.RWMutex
	tenants map[string]*Tenant[V]

	maxKeys    int64
	maxTenants int
	defTTL     time.Duration
	validate   func(string) error

	size atomic.Int64
	m    metrics
}

// New returns a ready-to-use Cache.
func New[V any](opts Options) *Cache[V] {
	if opts.MaxKeys <= 0 {
		opts.MaxKeys = DefaultMaxKeys
	}
	if opts.MaxTenants <= 0 {
		opts.MaxTenants = DefaultMaxTenants
	}
	if opts.Validator == nil {
		opts.Validator = ValidateTenantID
	}
	return &Cache[V]{
		tenants:    make(map[string]*Tenant[V]),
		maxKeys:    int64(opts.MaxKeys),
		maxTenants: opts.MaxTenants,
		defTTL:     opts.DefaultTTL,
		validate:   opts.Validator,
	}
}

// ValidateTenantID is the default tenant identifier validator.
// It accepts 1-63 characters from [a-zA-Z0-9._-] starting with an
// alphanumeric character, rejecting path separators, NUL bytes, whitespace
// and other characters usable for injection or key-encoding attacks.
func ValidateTenantID(id string) error {
	if len(id) == 0 || len(id) > 63 {
		return ErrInvalidTenant
	}
	for i := 0; i < len(id); i++ {
		ch := id[i]
		switch {
		case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z', ch >= '0' && ch <= '9':
		case ch == '.' || ch == '_' || ch == '-':
			if i == 0 {
				return ErrInvalidTenant
			}
		default:
			return ErrInvalidTenant
		}
	}
	return nil
}

// ResolveTenant validates a tenant identifier and returns its isolation
// token. Identical identifiers resolve to the same token; different tenants
// always get different namespaces. Invalid identifiers are rejected with
// ErrInvalidTenant and counted in Stats.
func (c *Cache[V]) ResolveTenant(id string) (*Tenant[V], error) {
	if err := c.validate(id); err != nil {
		c.m.rejTenant.Add(1)
		return nil, err
	}

	c.regMu.RLock()
	t := c.tenants[id]
	c.regMu.RUnlock()
	if t != nil {
		return t, nil
	}

	c.regMu.Lock()
	defer c.regMu.Unlock()
	if t = c.tenants[id]; t != nil {
		return t, nil
	}
	if len(c.tenants) >= c.maxTenants {
		c.m.rejTenLimit.Add(1)
		return nil, ErrTooManyTenants
	}
	ns := &namespace[V]{owner: c}
	empty := make(map[string]entry[V])
	ns.snap.Store(&empty)
	t = &Tenant[V]{label: id, ns: ns}
	c.tenants[id] = t
	return t, nil
}

// own reports whether the token is valid for this cache.
func (c *Cache[V]) own(t *Tenant[V]) bool {
	return t != nil && t.ns != nil && t.ns.owner == c
}

// Get returns the cached value for (tenant, name). A nil or foreign token is
// rejected as invalid and counted. Expired entries are removed lazily and
// reported as misses.
func (c *Cache[V]) Get(t *Tenant[V], name string) (V, bool) {
	var zero V
	if !c.own(t) {
		c.m.rejTenant.Add(1)
		return zero, false
	}
	snap := *t.ns.snap.Load()
	e, ok := snap[name]
	if !ok {
		c.m.misses.Add(1)
		return zero, false
	}
	if e.expiresAt != 0 && time.Now().UnixNano() > e.expiresAt {
		c.evictExpired(t.ns, name, e.expiresAt)
		c.m.misses.Add(1)
		return zero, false
	}
	c.m.hits.Add(1)
	return e.val, true
}

// evictExpired removes name if the snapshot still holds the same expired
// entry.
func (c *Cache[V]) evictExpired(ns *namespace[V], name string, expiresAt int64) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	cur := *ns.snap.Load()
	e, ok := cur[name]
	if !ok || e.expiresAt != expiresAt {
		return
	}
	next := make(map[string]entry[V], len(cur))
	for k, v := range cur {
		if k != name {
			next[k] = v
		}
	}
	ns.snap.Store(&next)
	c.size.Add(-1)
	c.m.expired.Add(1)
}

// Set stores val under (tenant, name). A positive ttl overrides the cache
// DefaultTTL; zero uses DefaultTTL; a negative ttl stores without expiry.
// Updating an existing key always succeeds. Inserting a new key beyond
// MaxKeys is rejected with ErrCacheFull and counted in Stats.
func (c *Cache[V]) Set(t *Tenant[V], name string, val V, ttl time.Duration) error {
	if !c.own(t) {
		c.m.rejTenant.Add(1)
		return ErrInvalidTenant
	}
	if ttl == 0 {
		ttl = c.defTTL
	}
	var expiresAt int64
	if ttl > 0 {
		expiresAt = time.Now().Add(ttl).UnixNano()
	}

	ns := t.ns
	ns.mu.Lock()
	defer ns.mu.Unlock()
	cur := *ns.snap.Load()
	_, exists := cur[name]
	if !exists {
		// Reserve a slot against the global hard cap.
		for {
			n := c.size.Load()
			if n >= c.maxKeys {
				c.m.rejFull.Add(1)
				return ErrCacheFull
			}
			if c.size.CompareAndSwap(n, n+1) {
				break
			}
		}
	}
	next := make(map[string]entry[V], len(cur)+1)
	for k, v := range cur {
		next[k] = v
	}
	next[name] = entry[V]{val: val, expiresAt: expiresAt}
	ns.snap.Store(&next)
	c.m.sets.Add(1)
	return nil
}

// Delete removes the entry for (tenant, name), if present.
func (c *Cache[V]) Delete(t *Tenant[V], name string) {
	if !c.own(t) {
		c.m.rejTenant.Add(1)
		return
	}
	ns := t.ns
	ns.mu.Lock()
	defer ns.mu.Unlock()
	cur := *ns.snap.Load()
	if _, ok := cur[name]; !ok {
		return
	}
	next := make(map[string]entry[V], len(cur)-1)
	for k, v := range cur {
		if k != name {
			next[k] = v
		}
	}
	ns.snap.Store(&next)
	c.size.Add(-1)
}

// PurgeTenant removes every cached entry belonging to the tenant, e.g. on
// tenant offboarding or when a connection switches tenant context and stale
// data must not linger. The token itself remains valid for future use.
func (c *Cache[V]) PurgeTenant(t *Tenant[V]) {
	if !c.own(t) {
		c.m.rejTenant.Add(1)
		return
	}
	ns := t.ns
	ns.mu.Lock()
	cur := *ns.snap.Load()
	n := len(cur)
	if n > 0 {
		empty := make(map[string]entry[V])
		ns.snap.Store(&empty)
	}
	ns.mu.Unlock()
	if n > 0 {
		c.size.Add(-int64(n))
		c.m.purged.Add(int64(n))
	}
}

// Len returns the current number of cached keys. It never exceeds MaxKeys.
func (c *Cache[V]) Len() int64 {
	return c.size.Load()
}

// Cap returns the hard upper bound on the number of cached keys.
func (c *Cache[V]) Cap() int64 {
	return c.maxKeys
}

// Stats returns a snapshot of the cache counters, including all rejection
// counters so operators can observe forged ids, capacity pressure and tenant
// registry overflows.
func (c *Cache[V]) Stats() Stats {
	c.regMu.RLock()
	tenants := int64(len(c.tenants))
	c.regMu.RUnlock()
	return Stats{
		Keys:                  c.size.Load(),
		Tenants:               tenants,
		Hits:                  c.m.hits.Load(),
		Misses:                c.m.misses.Load(),
		Sets:                  c.m.sets.Load(),
		Expired:               c.m.expired.Load(),
		Purged:                c.m.purged.Load(),
		RejectedInvalidTenant: c.m.rejTenant.Load(),
		RejectedCacheFull:     c.m.rejFull.Load(),
		RejectedTenantLimit:   c.m.rejTenLimit.Load(),
	}
}
