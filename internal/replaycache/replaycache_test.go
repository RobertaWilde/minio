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

package replaycache

import (
	"strconv"
	"sync"
	"testing"
	"time"
)

func newTestCache(t *testing.T, maxEntries int) (*Cache, *time.Time) {
	t.Helper()
	now := time.Unix(1_700_000_000, 0)
	c := New(maxEntries)
	c.now = func() time.Time { return now }
	return c, &now
}

func TestTakeIsSingleUse(t *testing.T) {
	c, _ := newTestCache(t, 4)

	if !c.Take("sig-a", time.Now().Add(time.Minute)) {
		t.Fatal("first presentation must be accepted")
	}
	if c.Take("sig-a", time.Now().Add(time.Minute)) {
		t.Fatal("second presentation of the same signature must be rejected")
	}
	if !c.Take("sig-b", time.Now().Add(time.Minute)) {
		t.Fatal("a different signature must be accepted")
	}
}

func TestTakeAfterExpiry(t *testing.T) {
	c, now := newTestCache(t, 4)

	if !c.Take("sig-a", now.Add(time.Second)) {
		t.Fatal("first presentation must be accepted")
	}

	*now = now.Add(2 * time.Second)
	if !c.Take("sig-a", now.Add(time.Second)) {
		t.Fatal("presentation after the entry expired is a new request and must be accepted")
	}
	if c.Take("sig-a", now.Add(time.Second)) {
		t.Fatal("replay within the new validity window must be rejected")
	}
}

func TestTakeAlreadyExpiredIsNotRetained(t *testing.T) {
	c, now := newTestCache(t, 4)

	if !c.Take("stale", now.Add(-time.Second)) {
		t.Fatal("an already expired key is not a replay")
	}
	if c.Len() != 0 {
		t.Fatalf("expired keys must not be retained, got len %d", c.Len())
	}
}

func TestLRUEvictionHonorsCap(t *testing.T) {
	c, now := newTestCache(t, 2)

	c.Take("sig-a", now.Add(time.Minute))
	c.Take("sig-b", now.Add(time.Minute))
	// Touch sig-a so sig-b becomes the least recently used entry.
	c.Take("sig-a", now.Add(time.Minute))
	c.Take("sig-c", now.Add(time.Minute))

	if c.Len() != 2 {
		t.Fatalf("cache must be capped at 2 entries, got %d", c.Len())
	}
	if !c.Take("sig-b", now.Add(time.Minute)) {
		t.Fatal("evicted LRU entry must be accepted as a fresh request")
	}
	// Re-recording sig-b makes sig-a the least recently used entry, so the
	// next insertion evicts sig-a rather than sig-c.
	c.Take("sig-c", now.Add(time.Minute))
	if c.Take("sig-b", now.Add(time.Minute)) {
		t.Fatal("retained entry must still detect replays")
	}
	if !c.Take("sig-a", now.Add(time.Minute)) {
		t.Fatal("evicted entry must be accepted as a fresh request")
	}
}

func TestDeleteExpired(t *testing.T) {
	c, now := newTestCache(t, 8)

	c.Take("sig-a", now.Add(time.Second))
	c.Take("sig-b", now.Add(time.Minute))

	*now = now.Add(2 * time.Second)
	c.DeleteExpired()

	if c.Len() != 1 {
		t.Fatalf("only the live entry should remain, got %d", c.Len())
	}
	if c.Take("sig-a", now.Add(time.Minute)) == false {
		t.Fatal("expired and purged entry must be accepted again")
	}
}

func TestConcurrentTake(t *testing.T) {
	c := New(64)

	var wg sync.WaitGroup
	for goroutine := 0; goroutine < 16; goroutine++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				c.Take("shared-"+strconv.Itoa(i%8), time.Now().Add(time.Minute))
			}
		}(goroutine)
	}
	wg.Wait()

	if c.Len() > 64 {
		t.Fatalf("cache exceeded its cap, got %d", c.Len())
	}
}
