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
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/minio/minio/internal/logger"
)

// presignV4Query builds a minimal but well-formed SigV4 presigned query for
// replay-identity tests. Signature values are arbitrary because the hook
// under test only keyes on the query identity; cryptographic verification is
// covered by the end-to-end acceptance script.
func presignV4Query(t *testing.T, expires string, extra url.Values) string {
	t.Helper()
	now := time.Now().UTC()
	values := url.Values{}
	values.Set("X-Amz-Algorithm", signV4Algorithm)
	values.Set("X-Amz-Credential", "minioadmin/"+now.Format(yyyymmdd)+"/us-east-1/s3/aws4_request")
	values.Set("X-Amz-Date", now.Format(iso8601Format))
	values.Set("X-Amz-Expires", expires)
	values.Set("X-Amz-SignedHeaders", "host")
	values.Set("X-Amz-Signature", "sig-"+strconv.FormatInt(now.UnixNano(), 16))
	for key, vals := range extra {
		values[key] = vals
	}
	return values.Encode()
}

func TestPresignReplayIdentityV4(t *testing.T) {
	query := presignV4Query(t, "300", nil)
	req := httptest.NewRequest("GET", "/bucket/object?"+query, nil)

	fp1, expiry1, ok := presignReplayIdentity(req)
	if !ok {
		t.Fatal("expected V4 presigned identity to be extracted")
	}
	if fp1 == "" {
		t.Fatal("fingerprint must not be empty")
	}
	if d := time.Until(expiry1); d < 290*time.Second || d > 300*time.Second+5*time.Second {
		t.Fatalf("unexpected expiry offset: %v", d)
	}

	// Re-parsing the same raw query yields the same fingerprint.
	req2 := httptest.NewRequest("GET", "/bucket/object?"+query, nil)
	fp2, _, ok := presignReplayIdentity(req2)
	if !ok || fp2 != fp1 {
		t.Fatalf("identical URL must map to the same fingerprint: %q vs %q (ok=%v)", fp1, fp2, ok)
	}

	// Parameter reordering is normalized: build a request whose query string
	// lists parameters in a different wire order but with identical values.
	parsed, err := url.ParseQuery(query)
	if err != nil {
		t.Fatal(err)
	}
	reordered := url.Values{}
	keys := make([]string, 0, len(parsed))
	for key := range parsed {
		keys = append(keys, key)
	}
	for i := len(keys) - 1; i >= 0; i-- {
		reordered[keys[i]] = parsed[keys[i]]
	}
	req3 := httptest.NewRequest("GET", "/bucket/object?"+reordered.Encode(), nil)
	fp3, _, ok := presignReplayIdentity(req3)
	if !ok || fp3 != fp1 {
		t.Fatalf("reordered equivalent URL must share fingerprint: %q vs %q (ok=%v)", fp1, fp3, ok)
	}

	// Changing any parameter changes the fingerprint.
	tampered := presignV4Query(t, "299", nil)
	req4 := httptest.NewRequest("GET", "/bucket/object?"+tampered, nil)
	fp4, _, ok := presignReplayIdentity(req4)
	if !ok || fp4 == fp1 {
		t.Fatal("tampered URL must produce a different fingerprint")
	}

	// Different path changes the fingerprint.
	req5 := httptest.NewRequest("GET", "/bucket/other?"+query, nil)
	fp5, _, ok := presignReplayIdentity(req5)
	if !ok || fp5 == fp1 {
		t.Fatal("different object path must produce a different fingerprint")
	}
}

func TestPresignReplayIdentityV2(t *testing.T) {
	expires := time.Now().Add(time.Hour).Unix()
	values := url.Values{}
	values.Set("AWSAccessKeyId", "minioadmin")
	values.Set("Expires", strconv.FormatInt(expires, 10))
	values.Set("Signature", "v2signature")
	req := httptest.NewRequest("GET", "/bucket/object?"+values.Encode(), nil)

	fp, expiry, ok := presignReplayIdentity(req)
	if !ok {
		t.Fatal("expected V2 presigned identity to be extracted")
	}
	if fp == "" {
		t.Fatal("fingerprint must not be empty")
	}
	if !expiry.Equal(time.Unix(expires, 0).UTC()) {
		t.Fatalf("unexpected V2 expiry: %v", expiry)
	}
}

func newReplayCtx() context.Context {
	return logger.SetReqInfo(context.Background(), &logger.ReqInfo{})
}

func TestCheckPresignedReplayFirstUseDedupAndReplay(t *testing.T) {
	// Unique URL per subtest run to avoid interaction with the global cache.
	query := presignV4Query(t, "3600", url.Values{"X-Unique-Test": []string{strconv.FormatInt(time.Now().UnixNano(), 16)}})
	newReq := func() *http.Request {
		return httptest.NewRequest("GET", "/bucket/object?"+query, nil)
	}

	// First HTTP request: first authentication call claims the fingerprint.
	ctx := newReplayCtx()
	req := newReq()
	if s3Err := checkPresignedReplay(ctx, req, authTypePresigned); s3Err != ErrNone {
		t.Fatalf("first use must be allowed, got %v", s3Err)
	}

	// Re-entrant authentication calls within the same HTTP request (same
	// ReqInfo marker) must not claim again or reject.
	if s3Err := checkPresignedReplay(ctx, req, authTypePresigned); s3Err != ErrNone {
		t.Fatalf("re-entrant check within the same request must be idempotent, got %v", s3Err)
	}

	// A second HTTP request carrying the identical URL has a fresh ReqInfo
	// and must be rejected as a replay.
	ctx2 := newReplayCtx()
	req2 := newReq()
	if s3Err := checkPresignedReplay(ctx2, req2, authTypePresigned); s3Err != ErrPresignedURLReplayed {
		t.Fatalf("identical reuse must return ErrPresignedURLReplayed, got %v", s3Err)
	}

	// A different URL is an independent first use.
	otherQuery := presignV4Query(t, "3600", url.Values{"X-Unique-Test": []string{"other-" + strconv.FormatInt(time.Now().UnixNano(), 16)}})
	otherReq := httptest.NewRequest("GET", "/bucket/object?"+otherQuery, nil)
	if s3Err := checkPresignedReplay(newReplayCtx(), otherReq, authTypePresigned); s3Err != ErrNone {
		t.Fatalf("distinct URL must be allowed, got %v", s3Err)
	}

	// Header-signed (non-presigned) requests are not tracked.
	signedReq := httptest.NewRequest("GET", "/bucket/object", nil)
	if s3Err := checkPresignedReplay(newReplayCtx(), signedReq, authTypeSigned); s3Err != ErrNone {
		t.Fatalf("header-signed requests must bypass replay guard, got %v", s3Err)
	}
}

func TestCheckPresignedReplayDisabled(t *testing.T) {
	t.Setenv(EnvPresignReplayProtection, "off")
	query := presignV4Query(t, "3600", url.Values{"X-Unique-Test": []string{"disabled-" + strconv.FormatInt(time.Now().UnixNano(), 16)}})
	req := httptest.NewRequest("GET", "/bucket/object?"+query, nil)

	ctx := newReplayCtx()
	if s3Err := checkPresignedReplay(ctx, req, authTypePresigned); s3Err != ErrNone {
		t.Fatalf("guard disabled: first use must pass, got %v", s3Err)
	}
	// Without the guard the same URL on a new request is allowed.
	ctx2 := newReplayCtx()
	req2 := httptest.NewRequest("GET", "/bucket/object?"+query, nil)
	if s3Err := checkPresignedReplay(ctx2, req2, authTypePresigned); s3Err != ErrNone {
		t.Fatalf("guard disabled: reuse must remain allowed for compatibility, got %v", s3Err)
	}
}
