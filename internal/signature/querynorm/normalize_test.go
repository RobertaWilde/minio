package querynorm

import (
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

func findIssue(codes []Issue, code IssueCode) bool {
	for _, issue := range codes {
		if issue.Code == code {
			return true
		}
	}
	return false
}

func segmentFor(t *testing.T, q *Query, key string) Segment {
	t.Helper()
	for _, seg := range q.Segments {
		if seg.Key == key {
			return seg
		}
	}
	t.Fatalf("segment for key %q not found in %+v", key, q.Segments)
	return Segment{}
}

// Empty explicit values and bare keys must be distinguishable in the
// structured output while sharing the canonical "key=" rendering.
func TestNormalizeEmptyValueVersusMissing(t *testing.T) {
	explicit := Normalize("a=")
	if len(explicit.Segments) != 1 {
		t.Fatalf("expected 1 segment, got %d", len(explicit.Segments))
	}
	emptySeg := explicit.Segments[0]
	if !emptySeg.HasEquals {
		t.Error("'a=' must record HasEquals=true")
	}
	if emptySeg.Value != "" || emptySeg.EncodedValue != "" {
		t.Errorf("explicit empty value must decode/encode to '', got value=%q encoded=%q", emptySeg.Value, emptySeg.EncodedValue)
	}
	if explicit.Canonical != "a=" {
		t.Errorf("canonical of 'a=' = %q, want %q", explicit.Canonical, "a=")
	}
	if !findIssue(emptySeg.Issues, IssueEmptyValue) {
		t.Error("expected IssueEmptyValue on 'a='")
	}

	missing := Normalize("a")
	missingSeg := missing.Segments[0]
	if missingSeg.HasEquals {
		t.Error("bare 'a' must record HasEquals=false (value missing)")
	}
	if missingSeg.Value != "" {
		t.Errorf("bare key decodes to empty value, got %q", missingSeg.Value)
	}
	if missing.Canonical != "a=" {
		t.Errorf("canonical of bare 'a' = %q, want %q (SigV4 always emits key=)", missing.Canonical, "a=")
	}
	if !findIssue(missingSeg.Issues, IssueMissingEquals) {
		t.Error("expected IssueMissingEquals on bare 'a'")
	}

	report := DiffQueries("a=", "a")
	if !report.CanonicalEqual {
		t.Error("'a=' and 'a' must produce the same canonical query string")
	}
	if report.Equal {
		t.Error("structured comparison must distinguish explicit empty value from missing value")
	}
	var foundPresence bool
	for _, diff := range report.Diffs {
		if diff.Kind == DiffPresenceMismatch {
			foundPresence = true
		}
	}
	if !foundPresence {
		t.Fatalf("expected DiffPresenceMismatch, got %+v", report.Diffs)
	}

	// A key that is absent entirely is a different case again.
	absent := DiffQueries("a=1", "")
	if absent.Equal || len(absent.Diffs) != 1 || absent.Diffs[0].Kind != DiffOnlyInFirst {
		t.Fatalf("expected one DiffOnlyInFirst for absent key, got %+v", absent.Diffs)
	}
}

// Duplicate same-name parameters are kept as separate segments and sorted
// by value in the canonical string, per the SigV4 spec.
func TestNormalizeDuplicateKeys(t *testing.T) {
	q := Normalize("a=2&a=1&b=x&a=3")

	if got, want := q.Canonical, "a=1&a=2&a=3&b=x"; got != want {
		t.Fatalf("canonical = %q, want %q", got, want)
	}

	if len(q.Segments) != 4 {
		t.Fatalf("expected 4 raw segments, got %d", len(q.Segments))
	}
	wantRawOrder := []string{"2", "1", "x", "3"}
	for i, wantValue := range wantRawOrder {
		if q.Segments[i].Value != wantValue {
			t.Errorf("raw segment %d value = %q, want %q (raw order must be preserved)", i, q.Segments[i].Value, wantValue)
		}
	}

	aSegments := 0
	for _, seg := range q.Segments {
		if seg.Key == "a" {
			aSegments++
			if !seg.Duplicate || seg.DuplicateCount != 3 {
				t.Errorf("segment %+v must be marked duplicate with count 3", seg)
			}
		}
		if seg.Key == "b" && (seg.Duplicate || seg.DuplicateCount != 1) {
			t.Errorf("single key b must not be duplicate: %+v", seg)
		}
	}
	if aSegments != 3 {
		t.Fatalf("expected 3 segments for key a, got %d", aSegments)
	}

	wantCanonicalOrder := []string{"1", "2", "3", "x"}
	for i, wantValue := range wantCanonicalOrder {
		if q.CanonicalSegments[i].Value != wantValue {
			t.Errorf("canonical segment %d value = %q, want %q", i, q.CanonicalSegments[i].Value, wantValue)
		}
	}

	// Identical duplicate values stay deterministic via wire position.
	same := Normalize("a=x&a=x")
	if same.Canonical != "a=x&a=x" {
		t.Errorf("identical duplicates canonical = %q", same.Canonical)
	}
	if same.CanonicalSegments[0].Position != 0 || same.CanonicalSegments[1].Position != 1 {
		t.Error("tie-break must preserve wire position for identical segments")
	}
}

// Non-ASCII keys (both percent-encoded and raw UTF-8 on the wire) normalize
// to the same uppercase RFC 3986 form.
func TestNormalizeNonASCIIKey(t *testing.T) {
	encoded := Normalize("%E4%B8%AD=%E5%80%BC")
	seg := encoded.Segments[0]
	if seg.Key != "中" || seg.Value != "值" {
		t.Errorf("decoded = %q=%q, want 中=值", seg.Key, seg.Value)
	}
	if seg.EncodedKey != "%E4%B8%AD" || seg.EncodedValue != "%E5%80%BC" {
		t.Errorf("encoded = %q=%q", seg.EncodedKey, seg.EncodedValue)
	}
	if encoded.Canonical != "%E4%B8%AD=%E5%80%BC" {
		t.Errorf("canonical = %q", encoded.Canonical)
	}
	if findIssue(seg.Issues, IssueEncodingVariant) {
		t.Error("already-canonical percent-encoding must not be flagged as encoding_variant")
	}

	rawUTF8 := Normalize("中=值")
	if rawUTF8.Canonical != encoded.Canonical {
		t.Errorf("raw UTF-8 canonical %q != percent-encoded canonical %q", rawUTF8.Canonical, encoded.Canonical)
	}
	rawSeg := rawUTF8.Segments[0]
	if !findIssue(rawSeg.Issues, IssueRawNonASCII) {
		t.Error("raw UTF-8 must be reported as raw_non_ascii")
	}
	if !findIssue(rawSeg.Issues, IssueEncodingVariant) {
		t.Error("raw UTF-8 wire form must be reported as encoding_variant")
	}

	if report := DiffQueries("中=值", "%E4%B8%AD=%E5%80%BC"); !report.Equal {
		t.Errorf("two encodings of the same key/value must compare equal structurally: %s", report)
	}
}

// Different wire encodings of the same logical parameters collapse to one
// canonical string and compare equal segment by segment.
func TestNormalizeEncodingDifferences(t *testing.T) {
	groups := [][]string{
		{"a+b=c+d", "a%20b=c%20d", "a b=c d"},
		{"x=%2F", "x=/"},
		{"p=%7E", "p=~"},
		{"k=%41", "k=A"},
		{"u=%e4", "u=%E4"},
	}

	// A percent-encoded '+' is a literal plus, whereas a wire '+' is a
	// form-encoded space; the two must not be conflated.
	if got := Canonical("z=1%2B2"); got != "z=1%2B2" {
		t.Errorf("percent-encoded plus must stay a literal plus: got %q", got)
	}
	if got := Canonical("z=1+2"); got != "z=1%202" {
		t.Errorf("wire '+' must become canonical %%20: got %q", got)
	}

	for groupIndex, group := range groups {
		want := Canonical(group[0])
		for _, raw := range group[1:] {
			if got := Canonical(raw); got != want {
				t.Errorf("group %d: Canonical(%q)=%q, want %q (from %q)", groupIndex, raw, got, want, group[0])
			}
			report := DiffQueries(group[0], raw)
			if !report.Equal {
				t.Errorf("group %d: %q vs %q must compare equal: %s", groupIndex, group[0], raw, report)
			}
		}
	}

	// Lowercase hex is normalized to uppercase.
	if got := Canonical("a=%2f"); got != "a=%2F" {
		t.Errorf("lowercase hex escape = %q, want uppercase %%2F", got)
	}
}

// Sorting follows character code point order of decoded names; the AWS
// documented example (F before b) is covered.
func TestCanonicalSortOrder(t *testing.T) {
	q := Normalize("F=1&b=2&a=3&A=4")
	if got, want := q.Canonical, "A=4&F=1&a=3&b=2"; got != want {
		t.Errorf("code-point sort canonical = %q, want %q", got, want)
	}

	// Decoded UTF-8 byte order puts '~' (0x7E) before a non-ASCII byte
	// (>= 0x80), matching Go's url.Values.Encode key ordering.
	q = Normalize("~=x&中=y")
	if got, want := q.Canonical, "~=x&%E4%B8%AD=y"; got != want {
		t.Errorf("UTF-8 code-point sort = %q, want %q", got, want)
	}
}

// The worked example from the AWS SigV4 canonical-request documentation.
func TestCanonicalAWSWorkedExample(t *testing.T) {
	raw := "prefix=somePrefix&marker=someMarker&max-keys=20"
	if got, want := Canonical(raw), "marker=someMarker&max-keys=20&prefix=somePrefix"; got != want {
		t.Errorf("AWS example canonical = %q, want %q", got, want)
	}
}

// Malformed percent escapes are handled deterministically instead of
// failing the whole normalization.
func TestNormalizeMalformedEscape(t *testing.T) {
	q := Normalize("a=%zz&b=ok")
	seg := segmentFor(t, q, "a")
	if seg.Value != "%zz" {
		t.Errorf("malformed escape should preserve literal '%%', got value %q", seg.Value)
	}
	if seg.EncodedValue != "%25zz" {
		t.Errorf("canonical encoding of literal %%zz = %q, want %%25zz", seg.EncodedValue)
	}
	if !findIssue(seg.Issues, IssueMalformedEscape) {
		t.Error("expected IssueMalformedEscape")
	}
	if q.Canonical != "a=%25zz&b=ok" {
		t.Errorf("canonical = %q", q.Canonical)
	}
	if Canonical("a=%zz") != Canonical("a=%zz") {
		t.Error("malformed query must normalize deterministically")
	}

	truncated := Normalize("a=%2")
	if truncated.Canonical != "a=%252" {
		t.Errorf("truncated escape canonical = %q, want a=%%252", truncated.Canonical)
	}
}

func TestNormalizeEmptyAndSeparatorEdgeCases(t *testing.T) {
	if q := Normalize(""); q.Canonical != "" || len(q.Segments) != 0 {
		t.Errorf("empty query: canonical=%q segments=%d", q.Canonical, len(q.Segments))
	}
	if q := Normalize("&&&"); q.Canonical != "" || len(q.Segments) != 0 {
		t.Errorf("separator-only query: canonical=%q segments=%d", q.Canonical, len(q.Segments))
	}
	if got := Canonical("a=b&&c=d"); got != "a=b&c=d" {
		t.Errorf("consecutive separators canonical = %q", got)
	}
	if got := Canonical("=v"); got != "=v" {
		t.Errorf("empty key canonical = %q, want =v", got)
	}
	if got := Canonical("a=b="); got != "a=b%3D" {
		t.Errorf("extra '=' inside value must be encoded: got %q", got)
	}
	// Semicolon is an ordinary character to this deterministic parser
	// (the legacy net/url parser rejects it; Diagnose reports that).
	if got := Canonical("a;b=1"); got != "a%3Bb=1" {
		t.Errorf("semicolon in key canonical = %q", got)
	}
}

// Diff reports segment-level value and presence differences and treats
// reordering that normalization removes as equal.
func TestDiffSegmentBySegment(t *testing.T) {
	report := DiffQueries("a=1&b=2", "a=1&b=3")
	if report.Equal || report.CanonicalEqual {
		t.Fatalf("expected differences, got equal=%v canonicalEqual=%v", report.Equal, report.CanonicalEqual)
	}
	if len(report.Diffs) != 1 || report.Diffs[0].Kind != DiffValueMismatch || report.Diffs[0].Key != "b" {
		t.Fatalf("unexpected diffs: %+v", report.Diffs)
	}
	if !strings.Contains(report.String(), "value_mismatch") {
		t.Errorf("report String() should mention the kind: %s", report.String())
	}

	missing := DiffQueries("a=1", "a=1&b=2")
	if len(missing.Diffs) != 1 || missing.Diffs[0].Kind != DiffOnlyInSecond {
		t.Fatalf("expected DiffOnlyInSecond, got %+v", missing.Diffs)
	}

	// Raw wire order differs but canonical order is deterministic.
	reordered := DiffQueries("b=2&a=1", "a=1&b=2")
	if !reordered.CanonicalEqual || !reordered.Equal {
		t.Errorf("normalized reordering must compare equal: %s", reordered)
	}

	if Diff(nil, nil).Equal != true {
		t.Error("nil queries must compare equal")
	}
}

// Diagnose pinpoints the exact legacy-vs-deterministic divergence caused
// by out-of-order duplicate values.
func TestDiagnoseDuplicateOrderDivergence(t *testing.T) {
	raw := "a=2&a=1&b=x"
	d := Diagnose(raw)
	if !d.LegacyAvailable {
		t.Fatal("legacy parser should accept the query")
	}
	if d.LegacyCanonical != "a=2&a=1&b=x" {
		t.Errorf("legacy canonical = %q", d.LegacyCanonical)
	}
	if d.Query.Canonical != "a=1&a=2&b=x" {
		t.Errorf("deterministic canonical = %q", d.Query.Canonical)
	}
	if !d.Divergent {
		t.Error("out-of-order duplicate values must be reported as divergent")
	}
	var foundOrder bool
	for _, diff := range d.Report.Diffs {
		if diff.Kind == DiffDuplicateOrder {
			foundOrder = true
		}
	}
	if !foundOrder {
		t.Fatalf("expected DiffDuplicateOrder in report: %s", d.Report.String())
	}
	rendered := d.String()
	for _, want := range []string{"deterministic canonical: a=1&a=2&b=x", "legacy canonical:        a=2&a=1&b=x", "duplicate_value_order"} {
		if !strings.Contains(rendered, want) {
			t.Errorf("diagnosis text missing %q\n---\n%s", want, rendered)
		}
	}

	// A well-formed single-valued query with encoding quirks does not
	// diverge from the historical normalization.
	quiet := Diagnose("prefix=photos%2F2026&space=a+b&u=%E4%B8%AD")
	if quiet.Divergent {
		t.Errorf("single-valued query must not diverge from legacy: %s", quiet.String())
	}

	// A semicolon query is rejected by the legacy parser but still
	// diagnosed deterministically.
	bad := Diagnose("a;b=1")
	if bad.LegacyAvailable || bad.Divergent {
		t.Errorf("semicolon query should make legacy unavailable, got available=%v divergent=%v", bad.LegacyAvailable, bad.Divergent)
	}
	if len(bad.Report.Diffs) != 1 || bad.Report.Diffs[0].Kind != DiffLegacyParserFailed {
		t.Fatalf("expected legacy_parser_failed diff, got %+v", bad.Report.Diffs)
	}
}

// For every well-formed unique-key query in the compatibility corpus the
// deterministic output must be byte-identical to the historical MinIO
// normalization (url.Values.Encode + '+' -> '%20').
func TestCanonicalMatchesLegacyForUniqueKeys(t *testing.T) {
	corpus := []string{
		"",
		"a=1",
		"a=",
		"a",
		"a=1&b=2&c=3",
		"X-Amz-Algorithm=AWS4-HMAC-SHA256",
		"X-Amz-Credential=AKIAEXAMPLE%2F20261205%2Fus-east-1%2Fs3%2Faws4_request",
		"X-Amz-SignedHeaders=host%3Bx-amz-date",
		"prefix=photos/2026/&max-keys=100&marker=",
		"space=hello+world",
		"space2=hello%20world",
		"reserved=!%24%26%27()*%2B%2C%3B%3D%3A%40%2F%3F",
		"tilde=~&dash=-&dot=.&under=_",
		"nonascii=%E4%B8%AD%E6%96%87",
		"rawutf8=日本語",
		"response-content-type=application%2Fjson",
		"a=b=c&d=",
		"%41=%42",
		"UPPER=ABC&lower=abc&digits=0123456789",
	}

	for _, raw := range corpus {
		legacy, err := LegacyCanonical(raw)
		if err != nil {
			t.Fatalf("LegacyCanonical(%q) unexpected error: %v", raw, err)
		}
		got := Canonical(raw)
		if got != legacy {
			t.Errorf("Canonical(%q)\n got: %s\nwant: %s", raw, got, legacy)
		}
		if d := Diagnose(raw); d.Divergent {
			t.Errorf("Diagnose(%q) reported divergence for unique-key query:\n%s", raw, d.String())
		}
	}
}

// Property checks over a deterministic pseudo-random corpus: normalization
// is deterministic and its output is stable under re-normalization.
func TestNormalizePropertiesRandomCorpus(t *testing.T) {
	rng := rand.New(rand.NewSource(68108))
	tokens := []string{
		"a", "b", "A", "F", "0", "-", "_", ".", "~",
		"%20", "+", "%2F", "%2f", "%3A", "%E4%B8%AD", "中",
		"!", "$", "&", "=", ";", ":", "/", "?", "%zz", "%2",
		"hello world", "c+d", "100", "",
	}

	for iteration := 0; iteration < 2000; iteration++ {
		pairs := make([]string, 0, rng.Intn(6)+1)
		for p := 0; p < rng.Intn(5)+1; p++ {
			key := tokens[rng.Intn(len(tokens))]
			value := tokens[rng.Intn(len(tokens))]
			switch rng.Intn(3) {
			case 0:
				pairs = append(pairs, key+"="+value)
			case 1:
				pairs = append(pairs, key)
			default:
				pairs = append(pairs, key+"="+value+"=extra")
			}
		}
		raw := strings.Join(pairs, "&")

		first := Normalize(raw)
		second := Normalize(raw)
		if !reflect.DeepEqual(first, second) {
			t.Fatalf("non-deterministic normalization for %q", raw)
		}

		reNormalized := Normalize(first.Canonical)
		if reNormalized.Canonical != first.Canonical {
			t.Fatalf("canonical not idempotent for %q:\nfirst:  %s\nsecond: %s", raw, first.Canonical, reNormalized.Canonical)
		}

		// The canonical string must only contain canonical encodings:
		// no literal '+' as space, no lowercase hex escape.
		if strings.Contains(first.Canonical, "+") {
			t.Errorf("canonical contains '+': %q (raw %q)", first.Canonical, raw)
		}
		if strings.ContainsAny(first.Canonical, "abcdef") && strings.Contains(first.Canonical, "%") {
			// Lowercase hex digits may legitimately appear inside unescaped
			// token text (e.g. key "abcdef"); check percent escapes only.
			for i := 0; i+2 < len(first.Canonical); i++ {
				if first.Canonical[i] == '%' {
					hx := first.Canonical[i+1 : i+3]
					if strings.ContainsAny(hx, "abcdef") {
						t.Errorf("lowercase hex escape %q in canonical %q (raw %q)", hx, first.Canonical, raw)
					}
				}
			}
		}
	}
}

func TestEncodeRFC3986Table(t *testing.T) {
	cases := map[string]string{
		"abcXYZ019-_.~": "abcXYZ019-_.~",
		" ":             "%20",
		"!":             "%21",
		"$":             "%24",
		"&":             "%26",
		"'":             "%27",
		"(":             "%28",
		")":             "%29",
		"*":             "%2A",
		"+":             "%2B",
		",":             "%2C",
		";":             "%3B",
		"=":             "%3D",
		":":             "%3A",
		"@":             "%40",
		"/":             "%2F",
		"?":             "%3F",
		"中":             "%E4%B8%AD",
	}
	for input, want := range cases {
		if got := EncodeRFC3986(input); got != want {
			t.Errorf("EncodeRFC3986(%q) = %q, want %q", input, got, want)
		}
	}
}
