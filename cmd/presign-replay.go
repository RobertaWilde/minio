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

package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/minio/minio/internal/config"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/minio/minio/internal/logger"
	"github.com/minio/minio/internal/presign"
	"github.com/minio/pkg/v3/env"
)

const (
	// EnvPresignReplayProtection toggles presigned-URL replay detection.
	// It is enabled by default so that identical presigned URLs can only be
	// consumed once. Set to "off" to restore the upstream reusable-URL
	// behavior for compatibility with clients that replay deliberately.
	EnvPresignReplayProtection = "MINIO_API_PRESIGN_REPLAY_PROTECTION"

	// EnvPresignReplayMaxEntries bounds the number of tracked fingerprints.
	EnvPresignReplayMaxEntries = "MINIO_API_PRESIGN_REPLAY_MAX_ENTRIES"

	presignReplayKeyVersion = "minio-presign-replay-v1"
)

// globalPresignReplayCache tracks fingerprints of presigned URLs that have
// already passed signature and expiry validation. It is safe for concurrent
// use across requests.
var globalPresignReplayCache = presign.NewCache(presignReplayMaxEntries())

func presignReplayProtectionEnabled() bool {
	switch strings.ToLower(env.Get(EnvPresignReplayProtection, config.EnableOn)) {
	case "off", "false", "0", "no", "n":
		return false
	default:
		// "on", "true", "1", "yes", unset and unknown values keep the
		// secure default of replay protection enabled.
		return true
	}
}

func presignReplayMaxEntries() int {
	maxEntries, err := strconv.Atoi(env.Get(EnvPresignReplayMaxEntries, strconv.Itoa(presign.DefaultMaxEntries)))
	if err != nil || maxEntries <= 0 {
		return presign.DefaultMaxEntries
	}
	return maxEntries
}

// checkPresignedReplay enforces replay detection (and therefore one-time use
// semantics) for presigned URLs.
//
// Expiry and signature integrity are validated earlier by
// doesPresignedSignatureMatch / doesPresignV2SignatureMatch, so an expired or
// tampered URL is rejected before this function runs. Here a request carrying
// an identical, fully valid presigned URL is consumed atomically: the first
// use claims its fingerprint, every later use within the URL's lifetime is
// rejected with ErrPresignedURLReplayed.
//
// Handlers may invoke authenticateRequest several times for one HTTP request
// (for example the main GetObject authentication plus object-lock permission
// checks, or CopyObject checking both destination and source); the
// request-scoped marker on ReqInfo makes the claim happen exactly once per
// request.
func checkPresignedReplay(ctx context.Context, r *http.Request, authType authType) APIErrorCode {
	if !presignReplayProtectionEnabled() || r == nil {
		return ErrNone
	}

	switch authType {
	case authTypePresigned, authTypePresignedV2:
	default:
		return ErrNone
	}

	reqInfo := logger.GetReqInfo(ctx)
	if reqInfo.PresignReplayChecked() {
		return ErrNone
	}

	fingerprint, expiresAt, ok := presignReplayIdentity(r)
	if !ok {
		// Malformed or unsupported presign query parameters are already
		// rejected by signature validation; fail open only for bookkeeping.
		return ErrNone
	}

	if !globalPresignReplayCache.Claim(fingerprint, expiresAt) {
		logger.Event(ctx, "authN", "Presigned URL replay rejected for %s %s", r.Method, r.URL.Path)
		return ErrPresignedURLReplayed
	}

	reqInfo.MarkPresignReplayChecked()
	return ErrNone
}

// presignReplayIdentity returns the stable replay fingerprint of a presigned
// request together with the absolute instant at which the URL expires.
//
// The query string is parsed from r.URL.RawQuery rather than r.Form because
// the SigV2 verification path deletes the Expires parameter from r.Form on
// success. Query parameters are canonicalized (sorted, encoded) so that
// harmless parameter reordering does not create a second identity for the
// same signed URL, while any value change produces a different fingerprint
// (and is independently rejected by signature verification).
func presignReplayIdentity(r *http.Request) (fingerprint string, expiresAt time.Time, ok bool) {
	if r.URL == nil {
		return "", time.Time{}, false
	}

	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return "", time.Time{}, false
	}

	if _, isV4 := query[xhttp.AmzCredential]; isV4 {
		dateRaw := query.Get(xhttp.AmzDate)
		expiresRaw := query.Get(xhttp.AmzExpires)
		if dateRaw == "" || expiresRaw == "" {
			return "", time.Time{}, false
		}
		signedAt, err := time.Parse(iso8601Format, dateRaw)
		if err != nil {
			return "", time.Time{}, false
		}
		expiresSeconds, err := strconv.ParseInt(expiresRaw, 10, 64)
		if err != nil || expiresSeconds <= 0 {
			return "", time.Time{}, false
		}
		expiresAt = signedAt.Add(time.Duration(expiresSeconds) * time.Second)
		return buildPresignReplayFingerprint("v4", r.Method, r.URL.Path, query), expiresAt, true
	}

	if _, isV2 := query[xhttp.AmzAccessKeyID]; isV2 {
		expiresRaw := query.Get(xhttp.Expires)
		if expiresRaw == "" {
			return "", time.Time{}, false
		}
		expiresUnix, err := strconv.ParseInt(expiresRaw, 10, 64)
		if err != nil || expiresUnix <= 0 {
			return "", time.Time{}, false
		}
		expiresAt = time.Unix(expiresUnix, 0).UTC()
		return buildPresignReplayFingerprint("v2", r.Method, r.URL.Path, query), expiresAt, true
	}

	return "", time.Time{}, false
}

// buildPresignReplayFingerprint derives an opaque SHA-256 identity for the
// canonicalized presigned request. The fingerprint never stores the URL
// itself or any secret material.
func buildPresignReplayFingerprint(kind, method, path string, query url.Values) string {
	hash := sha256.New()
	hash.Write([]byte(presignReplayKeyVersion))
	hash.Write([]byte{'\n'})
	hash.Write([]byte(kind))
	hash.Write([]byte{'\n'})
	hash.Write([]byte(method))
	hash.Write([]byte{'\n'})
	hash.Write([]byte(path))
	hash.Write([]byte{'\n'})
	hash.Write([]byte(query.Encode()))
	return hex.EncodeToString(hash.Sum(nil))
}
