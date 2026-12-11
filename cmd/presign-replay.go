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

package cmd

import (
	"strconv"
	"time"

	"github.com/minio/minio/internal/replaycache"
	"github.com/minio/pkg/v3/env"
)

// defaultPresignedReplayCacheEntries is the default cap on the number of
// presigned signatures tracked for replay protection. The cap is a hard
// upper bound on memory; least recently used entries are evicted once it is
// reached.
const defaultPresignedReplayCacheEntries = 100_000

func newPresignedReplayCache() *replaycache.Cache {
	maxEntries, err := strconv.Atoi(env.Get("MINIO_PRESIGNED_REPLAY_CACHE", strconv.Itoa(defaultPresignedReplayCacheEntries)))
	if err != nil || maxEntries <= 0 {
		maxEntries = defaultPresignedReplayCacheEntries
	}
	return replaycache.New(maxEntries)
}

// checkPresignedReplay records the given presigned signature and reports
// whether it is being replayed. It must only be invoked after every other
// authentication check (expiry, signature comparison, credential validity)
// has succeeded, so an attacker cannot poison the cache with unauthenticated
// requests and the returned error always matches real permissions.
//
// The key is namespaced by signature version because V2 and V4 signatures
// have different shapes and could otherwise collide.
func checkPresignedReplay(version, signature string, expiresAt time.Time) APIErrorCode {
	if !globalPresignedReplayProtection {
		return ErrNone
	}
	key := version + ":" + signature
	if !globalPresignedReplayCache.Take(key, expiresAt) {
		return ErrReplayedPresignRequest
	}
	return ErrNone
}
