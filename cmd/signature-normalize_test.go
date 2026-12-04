package cmd

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	xhttp "github.com/minio/minio/internal/http"
	"github.com/minio/minio/internal/signature/querynorm"
)

// signV4HeaderForNormalizeTest signs req with an Authorization header over
// the supplied canonical query using the root test credentials. It mirrors
// the production SigV4 string-to-sign construction.
func signV4HeaderForNormalizeTest(t *testing.T, req *http.Request, canonicalQuery, region string, date time.Time) string {
	t.Helper()
	extractedSignedHeaders := make(http.Header)
	extractedSignedHeaders.Set("host", req.Host)

	canonicalRequest := getCanonicalRequest(extractedSignedHeaders, emptySHA256, canonicalQuery, req.URL.Path, req.Method)
	scope := getScope(date, region)
	stringToSign := getStringToSign(canonicalRequest, date, scope)
	signingKey := getSigningKey(globalActiveCred.SecretKey, date, region, serviceS3)
	signature := getSignature(signingKey, stringToSign)

	return fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=host, Signature=%s",
		globalActiveCred.AccessKey, scope, signature)
}

// TestSignatureV4DeterministicQueryNormalization verifies that requests
// signed with the deterministic SigV4 canonical query (sorted duplicate
// values, RFC 3986 encoding, empty/missing handling) verify on the server,
// while a client using the legacy order-preserving normalization fails and
// the diagnostic pinpoints the duplicate ordering divergence.
func TestSignatureV4DeterministicQueryNormalization(t *testing.T) {
	const region = "us-east-1"

	// Wire order deliberately places duplicate values out of canonical
	// order and covers an explicit empty value, a bare key (missing
	// value), a percent-encoded non-ASCII value and a '+' space.
	const rawQuery = "z=1&a=2&a=1&m=&k&n=%E4%B8%AD&s=hello+world"
	const wantCanonical = "a=1&a=2&k=&m=&n=%E4%B8%AD&s=hello%20world&z=1"
	const wantLegacy = "a=2&a=1&k=&m=&n=%E4%B8%AD&s=hello%20world&z=1"

	date := UTCNow()
	dateStr := date.Format(iso8601Format)

	if got := querynorm.Canonical(rawQuery); got != wantCanonical {
		t.Fatalf("deterministic canonical =\n%s\nwant\n%s", got, wantCanonical)
	}
	legacy, err := querynorm.LegacyCanonical(rawQuery)
	if err != nil {
		t.Fatalf("LegacyCanonical: %v", err)
	}
	if legacy != wantLegacy {
		t.Fatalf("legacy canonical =\n%s\nwant\n%s", legacy, wantLegacy)
	}

	diagnosis := querynorm.Diagnose(rawQuery)
	if !diagnosis.Divergent {
		t.Fatal("Diagnose must flag the out-of-order duplicate values as divergent")
	}
	var foundDuplicateOrderDiff bool
	for _, diff := range diagnosis.Report.Diffs {
		if diff.Kind == querynorm.DiffDuplicateOrder {
			foundDuplicateOrderDiff = true
		}
	}
	if !foundDuplicateOrderDiff {
		t.Fatalf("diagnosis must include a duplicate_value_order segment diff:\n%s", diagnosis.String())
	}

	t.Run("deterministic canonical client verifies", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, "http://example.com/bucket?"+rawQuery, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(xhttp.AmzDate, dateStr)
		req.Header.Set(xhttp.Authorization,
			signV4HeaderForNormalizeTest(t, req, wantCanonical, region, date))

		if code := doesSignatureMatch(emptySHA256, req, "", serviceS3); code != ErrNone {
			t.Fatalf("expected ErrNone for deterministic client, got %s", niceError(code))
		}
	})

	t.Run("legacy order client mismatch is rejected", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, "http://example.com/bucket?"+rawQuery, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(xhttp.AmzDate, dateStr)
		req.Header.Set(xhttp.Authorization,
			signV4HeaderForNormalizeTest(t, req, legacy, region, date))

		if code := doesSignatureMatch(emptySHA256, req, "", serviceS3); code != ErrSignatureDoesNotMatch {
			t.Fatalf("expected ErrSignatureDoesNotMatch for legacy-order client, got %s", niceError(code))
		}
	})

	t.Run("explicit empty value and bare key both verify", func(t *testing.T) {
		for _, raw := range []string{"a=", "a"} {
			req, err := http.NewRequest(http.MethodGet, "http://example.com/b?"+raw, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set(xhttp.AmzDate, dateStr)
			canonical := querynorm.Canonical(raw)
			if canonical != "a=" {
				t.Fatalf("raw %q canonical = %q, want a=", raw, canonical)
			}
			req.Header.Set(xhttp.Authorization,
				signV4HeaderForNormalizeTest(t, req, canonical, region, date))

			if code := doesSignatureMatch(emptySHA256, req, "", serviceS3); code != ErrNone {
				t.Errorf("raw %q: expected ErrNone, got %s", raw, niceError(code))
			}
		}
	})
}

// TestSignatureV4PresignedDuplicateQueryNormalization exercises the
// presigned verification path end to end with duplicate parameters and
// encoding boundaries. The client signs the same deterministic canonical
// query the server reconstructs from the request form, so the request must
// verify despite the wire order of duplicate values.
func TestSignatureV4PresignedDuplicateQueryNormalization(t *testing.T) {
	cred := globalActiveCred
	const region = "us-east-1"
	const host = "example.com"
	const requestPath = "/bucket"

	date := UTCNow()
	dateStr := date.Format(iso8601Format)
	const expiresSeconds = 3600
	scope := getScope(date, region)
	credential := cred.AccessKey + SlashSeparator + scope

	// Build the presigned query exactly as a client would, including
	// duplicate values in non-sorted wire order and boundary values.
	query := make(url.Values)
	query.Set(xhttp.AmzAlgorithm, signV4Algorithm)
	query.Set(xhttp.AmzDate, dateStr)
	query.Set(xhttp.AmzExpires, strconv.Itoa(expiresSeconds))
	query.Set(xhttp.AmzSignedHeaders, "host")
	query.Set(xhttp.AmzCredential, credential)
	query.Set(xhttp.AmzContentSha256, unsignedPayload)
	query["dup"] = []string{"2", "1"}
	query.Set("empty", "")
	query.Set("name", "中")
	query.Set("space", "hello world")

	// The server reconstructs the canonical query from the parsed form
	// and applies the same deterministic normalization.
	canonicalQuery := canonicalQueryString(query.Encode())
	wantCanonical := "X-Amz-Algorithm=" + signV4Algorithm +
		"&X-Amz-Content-Sha256=" + unsignedPayload +
		"&X-Amz-Credential=" + url.QueryEscape(credential) +
		"&X-Amz-Date=" + dateStr +
		"&X-Amz-Expires=3600&X-Amz-SignedHeaders=host" +
		"&dup=1&dup=2&empty=&name=%E4%B8%AD&space=hello%20world"
	if canonicalQuery != wantCanonical {
		t.Fatalf("unexpected reconstructed canonical query:\n got %s\nwant %s", canonicalQuery, wantCanonical)
	}

	extractedSignedHeaders := make(http.Header)
	extractedSignedHeaders.Set("host", host)
	canonicalRequest := getCanonicalRequest(extractedSignedHeaders, unsignedPayload, canonicalQuery, requestPath, http.MethodGet)
	stringToSign := getStringToSign(canonicalRequest, date, scope)
	signingKey := getSigningKey(cred.SecretKey, date, region, serviceS3)
	signature := getSignature(signingKey, stringToSign)

	requestURL := "http://" + host + requestPath + "?" + query.Encode() +
		"&" + xhttp.AmzSignature + "=" + signature
	req, err := http.NewRequest(http.MethodGet, requestURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	if err := req.ParseForm(); err != nil {
		t.Fatal(err)
	}

	if code := doesPresignedSignatureMatch(unsignedPayload, req, "", serviceS3); code != ErrNone {
		t.Fatalf("expected ErrNone for deterministic presigned client, got %s", niceError(code))
	}
}
