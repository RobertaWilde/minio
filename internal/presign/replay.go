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

// Package presign provides replay detection for presigned URLs.
//
// A presigned URL is a bearer capability: anyone holding the exact URL can
// use it until its signature expires. The Cache below records fingerprints
// of URLs that have already been consumed so that identical replays can be
// rejected. Entries carry the absolute expiry instant of the corresponding
// presigned URL and are evicted lazily, keeping memory usage bounded.
package presign

import (
	"sort"
	"sync"
	"time"
)

// DefaultMaxEntries is the hard upper bound on tracked fingerprints.
// Each entry only stores a fixed-size hash and an expiry timestamp.
const DefaultMaxEntries = 100000

// Cache is a concurrency-safe, bounded TTL cache of consumed presigned URL
// fingerprints.
type Cache struct {
	mu      sync.Mutex
	entries map[string]time.Time
	max     int
	now     func() time.Time
}

// NewCache creates a replay cache that keeps at most maxEntries fingerprints.
// A non-positive maxEntries falls back to DefaultMaxEntries.
func NewCache(maxEntries int) *Cache {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}
	return &Cache{
		entries: make(map[string]time.Time),
		max:     maxEntries,
		now:     time.Now,
	}
}

// Claim atomically registers key as consumed with the given absolute expiry.
// It returns true when the caller owns the first use of key. When key is
// already present and still valid (i.e. the URL is being replayed) it returns
// false and leaves the original entry untouched. Expired entries are treated
// as absent and replaced.
func (c *Cache) Claim(key string, expiresAt time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.now()
	if expiry, ok := c.entries[key]; ok && now.Before(expiry) {
		return false
	}

	c.entries[key] = expiresAt
	if len(c.entries) > c.max {
		c.evictLocked(now)
	}
	return true
}

// Seen reports whether key has already been consumed and is still valid.
// It does not record anything.
func (c *Cache) Seen(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	expiry, ok := c.entries[key]
	return ok && c.now().Before(expiry)
}

// Len returns the number of fingerprints currently held, including entries
// that have expired but have not been swept yet.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// evictLocked removes expired entries and, if the cache is still over its
// capacity, drops the entries with the earliest expiry times. The caller
// must hold c.mu.
func (c *Cache) evictLocked(now time.Time) {
	for key, expiry := range c.entries {
		if !now.Before(expiry) {
			delete(c.entries, key)
		}
	}
	if len(c.entries) <= c.max {
		return
	}

	type entry struct {
		key    string
		expiry time.Time
	}

	all := make([]entry, 0, len(c.entries))
	for key, expiry := range c.entries {
		all = append(all, entry{key: key, expiry: expiry})
	}
	sort.Slice(all, func(i, j int) bool {
		return all[i].expiry.Before(all[j].expiry)
	})

	for i := 0; i < len(all)-c.max && i < len(all); i++ {
		delete(c.entries, all[i].key)
	}
}
