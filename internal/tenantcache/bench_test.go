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
	"fmt"
	"math"
	"sync"
	"testing"
)

// baselineCache mirrors the existing in-repo metadata cache implementation
// (see cmd/bucket-metadata-sys.go): a plain map[string]V guarded by a single
// sync.RWMutex, keyed by object name only.
type baselineCache[V any] struct {
	mu sync.RWMutex
	m  map[string]V
}

func newBaselineCache[V any]() *baselineCache[V] {
	return &baselineCache[V]{m: make(map[string]V)}
}

func (b *baselineCache[V]) Get(name string) (V, bool) {
	b.mu.RLock()
	v, ok := b.m[name]
	b.mu.RUnlock()
	return v, ok
}

func (b *baselineCache[V]) Set(name string, v V) {
	b.mu.Lock()
	b.m[name] = v
	b.mu.Unlock()
}

const benchKeys = 4096

func benchNames() []string {
	names := make([]string, benchKeys)
	for i := range names {
		names[i] = fmt.Sprintf("bucket-%d/object-%064d", i%8, i)
	}
	return names
}

func BenchmarkBaselineGet(b *testing.B) {
	bc := newBaselineCache[int]()
	names := benchNames()
	for i, n := range names {
		bc.Set(n, i)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = bc.Get(names[i&(benchKeys-1)])
	}
}

func BenchmarkTenantCacheGet(b *testing.B) {
	c := New[int](Options{MaxKeys: benchKeys * 2})
	tok, err := c.ResolveTenant("bench-tenant")
	if err != nil {
		b.Fatal(err)
	}
	names := benchNames()
	for i, n := range names {
		if err := c.Set(tok, n, i, -1); err != nil {
			b.Fatal(err)
		}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = c.Get(tok, names[i&(benchKeys-1)])
	}
}

func BenchmarkBaselineGetParallel(b *testing.B) {
	bc := newBaselineCache[int]()
	names := benchNames()
	for i, n := range names {
		bc.Set(n, i)
	}
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			_, _ = bc.Get(names[i&(benchKeys-1)])
			i++
		}
	})
}

func BenchmarkTenantCacheGetParallel(b *testing.B) {
	c := New[int](Options{MaxKeys: benchKeys * 2})
	tok, err := c.ResolveTenant("bench-tenant")
	if err != nil {
		b.Fatal(err)
	}
	names := benchNames()
	for i, n := range names {
		if err := c.Set(tok, n, i, -1); err != nil {
			b.Fatal(err)
		}
	}
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			_, _ = c.Get(tok, names[i&(benchKeys-1)])
			i++
		}
	})
}

// bestOf returns the minimum ns/op over several benchmark runs, which is the
// most noise-resistant estimator of hot-path cost on a shared machine.
func bestOf(fn func(b *testing.B)) float64 {
	best := math.MaxFloat64
	for i := 0; i < 5; i++ {
		if ns := float64(testing.Benchmark(fn).NsPerOp()); ns < best {
			best = ns
		}
	}
	return best
}

// TestHitPathOverhead verifies that a tenant-isolated cache hit costs no more
// than 1.05x a hit on the existing (map + RWMutex) implementation.
func TestHitPathOverhead(t *testing.T) {
	if raceEnabled {
		t.Skip("timing assertions are not meaningful under the race detector")
	}
	base := bestOf(BenchmarkBaselineGet)
	isolated := bestOf(BenchmarkTenantCacheGet)
	ratio := isolated / base
	t.Logf("baseline hit: %.1f ns/op, tenant-isolated hit: %.1f ns/op, ratio: %.4f", base, isolated, ratio)
	if ratio > 1.05 {
		t.Fatalf("hit path overhead %.4fx exceeds the 1.05x budget", ratio)
	}
}
