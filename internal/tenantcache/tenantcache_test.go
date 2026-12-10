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

package tenantcache

import (
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"sync"
	"testing"
	"time"
)

func mustResolve[V any](t *testing.T, c *Cache[V], id string) *Tenant[V] {
	t.Helper()
	tok, err := c.ResolveTenant(id)
	if err != nil {
		t.Fatalf("ResolveTenant(%q): %v", id, err)
	}
	return tok
}

// Scenario 1: a single tenant gets plain cache semantics.
func TestSingleTenant(t *testing.T) {
	c := New[string](Options{MaxKeys: 16})
	ta := mustResolve(t, c, "tenant-a")

	if _, ok := c.Get(ta, "obj"); ok {
		t.Fatal("unexpected hit on empty cache")
	}
	if err := c.Set(ta, "obj", "meta-a", -1); err != nil {
		t.Fatal(err)
	}
	v, ok := c.Get(ta, "obj")
	if !ok || v != "meta-a" {
		t.Fatalf("got %q,%v want meta-a,true", v, ok)
	}
	// Update in place.
	if err := c.Set(ta, "obj", "meta-a2", -1); err != nil {
		t.Fatal(err)
	}
	if v, _ := c.Get(ta, "obj"); v != "meta-a2" {
		t.Fatalf("got %q want meta-a2", v)
	}
	c.Delete(ta, "obj")
	if _, ok := c.Get(ta, "obj"); ok {
		t.Fatal("entry survived Delete")
	}
	if n := c.Len(); n != 0 {
		t.Fatalf("Len() = %d, want 0", n)
	}
}

// Scenario 2+3: two tenants, same object names, fully isolated namespaces.
func TestCrossTenantSameNameIsolation(t *testing.T) {
	c := New[string](Options{MaxKeys: 16})
	ta := mustResolve(t, c, "tenant-a")
	tb := mustResolve(t, c, "tenant-b")

	if err := c.Set(ta, "shared-name", "meta-of-a", -1); err != nil {
		t.Fatal(err)
	}
	if err := c.Set(tb, "shared-name", "meta-of-b", -1); err != nil {
		t.Fatal(err)
	}

	if v, ok := c.Get(ta, "shared-name"); !ok || v != "meta-of-a" {
		t.Fatalf("tenant-a read %q,%v", v, ok)
	}
	if v, ok := c.Get(tb, "shared-name"); !ok || v != "meta-of-b" {
		t.Fatalf("tenant-b read %q,%v", v, ok)
	}

	// Deleting A's key must not touch B's entry.
	c.Delete(ta, "shared-name")
	if _, ok := c.Get(ta, "shared-name"); ok {
		t.Fatal("tenant-a entry survived Delete")
	}
	if v, ok := c.Get(tb, "shared-name"); !ok || v != "meta-of-b" {
		t.Fatalf("tenant-b entry clobbered by tenant-a Delete: %q,%v", v, ok)
	}

	// Purging B must not touch A.
	if err := c.Set(ta, "shared-name", "meta-of-a", -1); err != nil {
		t.Fatal(err)
	}
	c.PurgeTenant(tb)
	if _, ok := c.Get(tb, "shared-name"); ok {
		t.Fatal("tenant-b entry survived PurgeTenant")
	}
	if v, ok := c.Get(ta, "shared-name"); !ok || v != "meta-of-a" {
		t.Fatalf("tenant-a entry clobbered by tenant-b purge: %q,%v", v, ok)
	}
}

// Scenario 4: a single connection alternating between tenants must never
// observe the other tenant's data.
func TestTenantSwitching(t *testing.T) {
	c := New[int](Options{MaxKeys: 1024})
	tenants := make([]*Tenant[int], 8)
	for i := range tenants {
		tenants[i] = mustResolve(t, c, fmt.Sprintf("tenant-%d", i))
	}
	// Simulate a connection switching tenant context on every request.
	for round := 0; round < 100; round++ {
		for i, tok := range tenants {
			want := i*1000 + round
			if err := c.Set(tok, "current-object", want, -1); err != nil {
				t.Fatal(err)
			}
		}
	}
	for i, tok := range tenants {
		v, ok := c.Get(tok, "current-object")
		if want := i*1000 + 99; !ok || v != want {
			t.Fatalf("tenant %d read %d,%v want %d,true", i, v, ok, want)
		}
	}
}

// Forged / malformed tenant identifiers are rejected and observable.
func TestForgedTenantIDs(t *testing.T) {
	c := New[string](Options{MaxKeys: 16})
	good := mustResolve(t, c, "tenant-a")
	if err := c.Set(good, "obj", "meta", -1); err != nil {
		t.Fatal(err)
	}

	forged := []string{
		"",
		"tenant-a\x00admin",     // NUL-byte smuggling
		"tenant-a/../tenant-b",  // path traversal
		"tenant a",              // whitespace
		"tenant-a\x00",          // trailing NUL
		strings.Repeat("a", 64), // overlong
		"-leading-dash",
		".hidden",
		"tenant/eu-central", // separator injection
		"tenant\x00a",
		"tenant%00",
		"tenant..a/b",
	}
	for _, id := range forged {
		if _, err := c.ResolveTenant(id); !errors.Is(err, ErrInvalidTenant) {
			t.Fatalf("ResolveTenant(%q) = %v, want ErrInvalidTenant", id, err)
		}
	}

	// Nil tokens must be rejected without panicking, on every entry point.
	if _, ok := c.Get(nil, "obj"); ok {
		t.Fatal("Get(nil) returned a hit")
	}
	if err := c.Set(nil, "obj", "x", -1); !errors.Is(err, ErrInvalidTenant) {
		t.Fatalf("Set(nil) = %v", err)
	}
	c.Delete(nil, "obj")
	c.PurgeTenant(nil)

	st := c.Stats()
	if want := int64(len(forged) + 4); st.RejectedInvalidTenant != want {
		t.Fatalf("RejectedInvalidTenant = %d, want %d", st.RejectedInvalidTenant, want)
	}
	// Legitimate data untouched by the abuse attempts.
	if v, ok := c.Get(good, "obj"); !ok || v != "meta" {
		t.Fatalf("legitimate entry damaged: %q,%v", v, ok)
	}
	if st.Keys != 1 {
		t.Fatalf("Keys = %d, want 1", st.Keys)
	}
}

// Cache full: inserts are rejected observably, updates still work, and the
// hard cap holds under concurrent writers.
func TestCacheFullAndHardCap(t *testing.T) {
	const maxKeys = 64
	c := New[int](Options{MaxKeys: maxKeys})
	tok := mustResolve(t, c, "tenant-a")

	for i := 0; i < maxKeys; i++ {
		if err := c.Set(tok, fmt.Sprintf("k%d", i), i, -1); err != nil {
			t.Fatalf("Set #%d: %v", i, err)
		}
	}
	if err := c.Set(tok, "one-too-many", 0, -1); !errors.Is(err, ErrCacheFull) {
		t.Fatalf("Set beyond cap = %v, want ErrCacheFull", err)
	}
	// Updates of existing keys still succeed when full.
	if err := c.Set(tok, "k0", 1000, -1); err != nil {
		t.Fatalf("update on full cache: %v", err)
	}
	if v, _ := c.Get(tok, "k0"); v != 1000 {
		t.Fatalf("got %d want 1000", v)
	}
	// Freeing a slot allows a new insert.
	c.Delete(tok, "k1")
	if err := c.Set(tok, "refill", 1, -1); err != nil {
		t.Fatalf("Set after Delete: %v", err)
	}
	if st := c.Stats(); st.RejectedCacheFull != 1 || st.Keys != maxKeys {
		t.Fatalf("stats = %+v", st)
	}

	// Hammer the cap concurrently from many tenants; Len must never exceed it.
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			tk := mustResolve(t, c, fmt.Sprintf("hammer-%d", g))
			for i := 0; i < 500; i++ {
				_ = c.Set(tk, fmt.Sprintf("k%d", i), i, -1)
				if n := c.Len(); n > maxKeys {
					t.Errorf("Len() = %d exceeds cap %d", n, maxKeys)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	if n := c.Len(); n != maxKeys {
		t.Fatalf("Len() = %d, want exactly %d after saturation", n, maxKeys)
	}
	if st := c.Stats(); st.RejectedCacheFull == 0 {
		t.Fatal("expected observable full-cache rejections under concurrency")
	}
}

// Tenant registry has its own hard cap.
func TestTenantLimit(t *testing.T) {
	c := New[int](Options{MaxKeys: 16, MaxTenants: 4})
	for i := 0; i < 4; i++ {
		if _, err := c.ResolveTenant(fmt.Sprintf("t%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.ResolveTenant("t5"); !errors.Is(err, ErrTooManyTenants) {
		t.Fatalf("got %v, want ErrTooManyTenants", err)
	}
	if st := c.Stats(); st.RejectedTenantLimit != 1 || st.Tenants != 4 {
		t.Fatalf("stats = %+v", st)
	}
}

// TTL expiry: entries become invisible and are lazily reclaimed.
func TestTTLExpiry(t *testing.T) {
	c := New[string](Options{MaxKeys: 16})
	tok := mustResolve(t, c, "tenant-a")
	if err := c.Set(tok, "short", "v", 20*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if err := c.Set(tok, "forever", "v", -1); err != nil {
		t.Fatal(err)
	}
	time.Sleep(40 * time.Millisecond)
	if _, ok := c.Get(tok, "short"); ok {
		t.Fatal("expired entry returned")
	}
	if _, ok := c.Get(tok, "forever"); !ok {
		t.Fatal("non-expiring entry lost")
	}
	st := c.Stats()
	if st.Expired != 1 || st.Keys != 1 {
		t.Fatalf("stats = %+v", st)
	}
}

// Concurrent mixed workload: run with -race. Each goroutine owns disjoint
// (tenant, key) pairs, so every read must observe exactly what that goroutine
// wrote — any cross-tenant or cross-key bleed fails the test.
func TestConcurrentIsolation(t *testing.T) {
	c := New[int](Options{MaxKeys: 1 << 16})
	const tenants = 8
	const workers = 32
	const keysPerWorker = 50

	toks := make([]*Tenant[int], tenants)
	for i := range toks {
		toks[i] = mustResolve(t, c, fmt.Sprintf("tenant-%d", i))
	}

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(int64(w)))
			tok := toks[w%tenants]
			for iter := 0; iter < 200; iter++ {
				k := fmt.Sprintf("w%d-k%d", w, rng.Intn(keysPerWorker))
				switch rng.Intn(4) {
				case 0, 1:
					if err := c.Set(tok, k, w*1_000_000+iter, -1); err != nil {
						t.Error(err)
						return
					}
				case 2:
					if v, ok := c.Get(tok, k); ok {
						if owner := v / 1_000_000; owner != w {
							t.Errorf("worker %d read value owned by worker %d", w, owner)
							return
						}
					}
				case 3:
					c.Delete(tok, k)
				}
			}
		}(w)
	}
	wg.Wait()
}

// ResolveTenant must be concurrency-safe and return one token per id.
func TestConcurrentResolve(t *testing.T) {
	c := New[int](Options{MaxKeys: 16})
	const goroutines = 64
	tokens := make([]*Tenant[int], goroutines)
	var wg sync.WaitGroup
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			tok, err := c.ResolveTenant("shared-tenant")
			if err != nil {
				t.Error(err)
				return
			}
			tokens[i] = tok
		}(i)
	}
	wg.Wait()
	for i := 1; i < goroutines; i++ {
		if tokens[i] != tokens[0] {
			t.Fatal("ResolveTenant returned distinct tokens for one id")
		}
	}
	if st := c.Stats(); st.Tenants != 1 {
		t.Fatalf("Tenants = %d, want 1", st.Tenants)
	}
}
