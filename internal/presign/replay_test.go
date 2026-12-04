// Copyright (c) 2026 MinIO, Inc.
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

package presign

import (
	"sync"
	"testing"
	"time"
)

func newTestCache(maxEntries int) (*Cache, *time.Time) {
	now := time.Unix(1_700_000_000, 0).UTC()
	c := NewCache(maxEntries)
	c.now = func() time.Time { return now }
	return c, &now
}

func TestCacheClaimFirstUseAndReplay(t *testing.T) {
	c, now := newTestCache(10)
	expiresAt := now.Add(time.Hour)

	if !c.Claim("url-fingerprint-1", expiresAt) {
		t.Fatal("first claim must be accepted")
	}
	if c.Claim("url-fingerprint-1", expiresAt) {
		t.Fatal("identical second claim must be rejected as replay")
	}
	if !c.Seen("url-fingerprint-1") {
		t.Fatal("fingerprint must be reported as seen while valid")
	}
	if c.Len() != 1 {
		t.Fatalf("expected exactly one entry, got %d", c.Len())
	}

	// A different URL is an independent first use.
	if !c.Claim("url-fingerprint-2", expiresAt) {
		t.Fatal("distinct fingerprint must be accepted")
	}
}

func TestCacheClaimAfterExpiry(t *testing.T) {
	c, now := newTestCache(10)

	if !c.Claim("expiring", now.Add(time.Second)) {
		t.Fatal("first claim must be accepted")
	}

	*now = now.Add(2 * time.Second)
	if c.Seen("expiring") {
		t.Fatal("expired fingerprint must not be reported as seen")
	}
	// Expired entries are replaced, so the same fingerprint can be claimed
	// again for a freshly issued URL (same hash space is not expected in
	// practice, but the cache semantics must stay well-defined).
	if !c.Claim("expiring", now.Add(time.Hour)) {
		t.Fatal("claim after expiry must succeed and replace the old entry")
	}
	if !c.Seen("expiring") {
		t.Fatal("re-claimed fingerprint must be valid")
	}
}

func TestCacheEvictsExpiredThenOldest(t *testing.T) {
	c, now := newTestCache(3)

	c.Claim("short", now.Add(time.Minute))
	c.Claim("long-1", now.Add(time.Hour))
	c.Claim("long-2", now.Add(2*time.Hour))
	if c.Len() != 3 {
		t.Fatalf("expected 3 entries, got %d", c.Len())
	}

	// Adding a fourth entry over capacity first sweeps the expired "short".
	*now = now.Add(2 * time.Minute)
	c.Claim("long-3", now.Add(3*time.Hour))
	if c.Len() != 3 {
		t.Fatalf("expected capacity to stay at 3 after sweeping expired entry, got %d", c.Len())
	}
	if c.Seen("short") {
		t.Fatal("expired entry should have been swept")
	}
	if !c.Seen("long-3") {
		t.Fatal("newest entry must be present")
	}

	// All entries live: overflow evicts the one with earliest expiry.
	c.Claim("long-4", now.Add(4*time.Hour))
	if c.Len() != 3 {
		t.Fatalf("expected hard cap of 3, got %d", c.Len())
	}
	if c.Seen("long-1") {
		t.Fatal("earliest-expiry entry should have been evicted first")
	}
	if !c.Seen("long-2") || !c.Seen("long-3") || !c.Seen("long-4") {
		t.Fatal("entries with later expiry must be retained")
	}
}

func TestCacheConcurrentClaims(t *testing.T) {
	c, _ := newTestCache(10000)
	const goroutines = 64
	var wg sync.WaitGroup
	var accepted, rejected int64
	var mu sync.Mutex

	// All goroutines race to claim the SAME fingerprint: exactly one wins.
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if c.Claim("same-key", time.Now().Add(time.Hour)) {
				mu.Lock()
				accepted++
				mu.Unlock()
			} else {
				mu.Lock()
				rejected++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	if accepted != 1 {
		t.Fatalf("expected exactly one winning claim, got %d accepted / %d rejected", accepted, rejected)
	}
	if rejected != goroutines-1 {
		t.Fatalf("expected %d rejected replays, got %d", goroutines-1, rejected)
	}
}

func TestNewCacheDefaultCapacity(t *testing.T) {
	c := NewCache(0)
	if c.max != DefaultMaxEntries {
		t.Fatalf("expected default capacity %d, got %d", DefaultMaxEntries, c.max)
	}
}
