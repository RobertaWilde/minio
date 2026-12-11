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
	"context"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/minio/minio/internal/replaycache"
)

func setupPresignReplayTest(t *testing.T) {
	t.Helper()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	obj, fsDir, err := prepareFS(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(fsDir) })

	if err = newTestConfig(globalMinioDefaultRegion, obj); err != nil {
		t.Fatal(err)
	}

	// Start every test with an empty replay cache and with protection on.
	globalPresignedReplayCache = replaycache.New(1024)
	globalPresignedReplayProtection = true
	t.Cleanup(func() {
		globalPresignedReplayCache = newPresignedReplayCache()
		globalPresignedReplayProtection = true
	})
}

func newPresignedV4TestRequest(t *testing.T, expires int64) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://host/bucket/object", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = preSignV4(req, globalActiveCred.AccessKey, globalActiveCred.SecretKey, expires); err != nil {
		t.Fatal(err)
	}
	req.ParseForm()
	return req
}

func newPresignedV2TestRequest(t *testing.T, expires int64) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://host/bucket/object", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = preSignV2(req, globalActiveCred.AccessKey, globalActiveCred.SecretKey, expires); err != nil {
		t.Fatal(err)
	}
	req.RequestURI = req.URL.RequestURI()
	req.ParseForm()
	return req
}

func TestPresignedV4ReplayIsRejected(t *testing.T) {
	setupPresignReplayTest(t)

	first := newPresignedV4TestRequest(t, 60)
	if errCode := doesPresignedSignatureMatch(unsignedPayload, first, globalSite.Region(), serviceS3); errCode != ErrNone {
		t.Fatalf("first presigned request must succeed, got %s", niceError(errCode))
	}

	replay := newPresignedV4TestRequest(t, 60)
	if errCode := doesPresignedSignatureMatch(unsignedPayload, replay, globalSite.Region(), serviceS3); errCode != ErrReplayedPresignRequest {
		t.Fatalf("replay must be rejected with ErrReplayedPresignRequest, got %s", niceError(errCode))
	}
}

func TestPresignedV2ReplayIsRejected(t *testing.T) {
	setupPresignReplayTest(t)

	first := newPresignedV2TestRequest(t, 60)
	if errCode := doesPresignV2SignatureMatch(first); errCode != ErrNone {
		t.Fatalf("first presigned request must succeed, got %s", niceError(errCode))
	}

	replay := newPresignedV2TestRequest(t, 60)
	if errCode := doesPresignV2SignatureMatch(replay); errCode != ErrReplayedPresignRequest {
		t.Fatalf("replay must be rejected with ErrReplayedPresignRequest, got %s", niceError(errCode))
	}
}

func TestExpiredPresignedRequestIsRejectedBeforeReplayCheck(t *testing.T) {
	setupPresignReplayTest(t)

	// X-Amz-Date in the past with a short expiry: expiry must be enforced
	// and the failed request must not consume a replay-cache slot.
	req := newPresignedV4TestRequest(t, 1)
	req.Form.Set("X-Amz-Date", UTCNow().Add(-time.Hour).Format(iso8601Format))

	if errCode := doesPresignedSignatureMatch(unsignedPayload, req, globalSite.Region(), serviceS3); errCode != ErrExpiredPresignRequest {
		t.Fatalf("expired request must be rejected, got %s", niceError(errCode))
	}
	if globalPresignedReplayCache.Len() != 0 {
		t.Fatalf("failed authentication must not populate the replay cache, len=%d", globalPresignedReplayCache.Len())
	}
}

func TestPresignedReplayProtectionCanBeDisabled(t *testing.T) {
	setupPresignReplayTest(t)
	globalPresignedReplayProtection = false

	first := newPresignedV4TestRequest(t, 60)
	if errCode := doesPresignedSignatureMatch(unsignedPayload, first, globalSite.Region(), serviceS3); errCode != ErrNone {
		t.Fatalf("first presigned request must succeed, got %s", niceError(errCode))
	}

	replay := newPresignedV4TestRequest(t, 60)
	if errCode := doesPresignedSignatureMatch(unsignedPayload, replay, globalSite.Region(), serviceS3); errCode != ErrNone {
		t.Fatalf("replay must remain allowed when protection is disabled, got %s", niceError(errCode))
	}
	if globalPresignedReplayCache.Len() != 0 {
		t.Fatalf("no entries must be tracked when protection is disabled, len=%d", globalPresignedReplayCache.Len())
	}
}

func TestPresignedReplayCacheKeyIsSignatureScoped(t *testing.T) {
	setupPresignReplayTest(t)

	v4Req := newPresignedV4TestRequest(t, 60)
	if errCode := doesPresignedSignatureMatch(unsignedPayload, v4Req, globalSite.Region(), serviceS3); errCode != ErrNone {
		t.Fatalf("V4 presigned request must succeed, got %s", niceError(errCode))
	}

	// A different URL (different signature) must still be accepted even
	// though the cache already holds another presigned signature.
	other, err := http.NewRequest(http.MethodGet, "http://host/bucket/other-object", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = preSignV4(other, globalActiveCred.AccessKey, globalActiveCred.SecretKey, 60); err != nil {
		t.Fatal(err)
	}
	other.ParseForm()
	if errCode := doesPresignedSignatureMatch(unsignedPayload, other, globalSite.Region(), serviceS3); errCode != ErrNone {
		t.Fatalf("distinct presigned URL must not be treated as a replay, got %s", niceError(errCode))
	}

	// Replaying the exact original request must still fail.
	replay, err := http.NewRequest(http.MethodGet, "http://host/bucket/object?"+v4Req.Form.Encode(), nil)
	if err != nil {
		t.Fatal(err)
	}
	replay.ParseForm()
	if errCode := doesPresignedSignatureMatch(unsignedPayload, replay, globalSite.Region(), serviceS3); errCode != ErrReplayedPresignRequest {
		t.Fatalf("original URL replay must be rejected, got %s", niceError(errCode))
	}

	// V2 and V4 namespaces must not collide.
	v2Req := newPresignedV2TestRequest(t, 60)
	if errCode := doesPresignV2SignatureMatch(v2Req); errCode != ErrNone {
		t.Fatalf("V2 presigned request must succeed, got %s", niceError(errCode))
	}
	if errCode := doesPresignV2SignatureMatch(v2Req); errCode != ErrReplayedPresignRequest {
		t.Fatalf("V2 replay must be rejected independently of V4 entries, got %s", niceError(errCode))
	}
}
