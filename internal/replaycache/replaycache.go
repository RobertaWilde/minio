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

// Package replaycache provides a bounded, in-memory cache used to make
// signed requests single-use. Every successfully verified signature is
// recorded under a key derived from the signature itself; a second
// presentation of the same signature while the entry is still live is
// rejected as a replay.
//
// The cache bounds its resource usage in two ways:
//
//   - Each entry carries its own expiry and is lazily evicted once the
//     underlying signed request can no longer be valid, so entries never
//     outlive the request they protect.
//   - The number of entries is capped; once the cap is reached the least
//     recently used entry is evicted, keeping per-request work and memory
//     consumption at a fixed upper bound.
package replaycache

import (
	"container/list"
	"sync"
	"time"
)

// DefaultMaxEntries is the cap applied when New receives a non-positive
// value. It is deliberately small: entries only have to live for the
// lifetime of a presigned URL (at most seven days for SigV4) and the cap
// exists solely to guarantee a hard memory ceiling.
const DefaultMaxEntries = 100_000

type entry struct {
	key       string
	expiresAt time.Time
}

// Cache is a concurrency-safe, bounded set of seen keys with per-entry
// expiry. The zero value is not usable; use New to construct one.
type Cache struct {
	mu         sync.Mutex
	items      map[string]*list.Element
	lru        *list.List
	maxEntries int
	now        func() time.Time
}

// New creates a Cache capped at maxEntries live entries. A non-positive
// maxEntries falls back to DefaultMaxEntries.
func New(maxEntries int) *Cache {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}
	return &Cache{
		items:      make(map[string]*list.Element),
		lru:        list.New(),
		maxEntries: maxEntries,
		now:        time.Now,
	}
}

// Take atomically records key for the first time and returns true. If key
// was already recorded and its entry has not expired, Take returns false
// without mutating the cache. An expired entry is treated as absent: the
// key is re-recorded with the new expiresAt and Take returns true.
//
// expiresAt is the point in time after which the signed request this key
// represents is itself invalid; the entry is kept only until then.
func (c *Cache) Take(key string, expiresAt time.Time) bool {
	now := c.now()

	c.mu.Lock()
	defer c.mu.Unlock()

	if elem, ok := c.items[key]; ok {
		switch current, ok := elem.Value.(*entry); {
		case !ok:
			c.removeElement(elem)
		case current.expiresAt.After(now):
			// Live entry: this is a replay. Refresh recency so actively
			// replayed signatures are not the ones selected for eviction.
			c.lru.MoveToFront(elem)
			return false
		default:
			// Entry already expired: remove it and re-record below.
			c.removeElement(elem)
		}
	}

	// Do not retain entries that are invalid already.
	if !expiresAt.After(now) {
		return true
	}

	c.evictExpiredLocked(now)

	elem := c.lru.PushFront(&entry{key: key, expiresAt: expiresAt})
	c.items[key] = elem

	for c.lru.Len() > c.maxEntries {
		c.removeElement(c.lru.Back())
	}
	return true
}

// Len returns the number of entries currently held, including entries that
// have expired but not yet been lazily evicted. It is primarily intended
// for tests and diagnostics.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lru.Len()
}

// DeleteExpired drops every entry whose expiry has passed. It is safe to
// call concurrently and is also invoked lazily from Take.
func (c *Cache) DeleteExpired() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.evictExpiredLocked(c.now())
}

func (c *Cache) evictExpiredLocked(now time.Time) {
	for elem := c.lru.Back(); elem != nil; {
		prev := elem.Prev()
		ent, ok := elem.Value.(*entry)
		if ok && ent.expiresAt.After(now) {
			elem = prev
			continue
		}
		c.removeElement(elem)
		elem = prev
	}
}

func (c *Cache) removeElement(elem *list.Element) {
	if elem == nil {
		return
	}
	c.lru.Remove(elem)
	if ent, ok := elem.Value.(*entry); ok {
		delete(c.items, ent.key)
	}
}
