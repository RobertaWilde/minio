// Package querynorm provides deterministic normalization for the query
// string that participates in AWS Signature Version 4.
//
// The canonicalization rules implemented here are the SigV4 rules:
//
//   - Each parameter name and value is decoded from the wire encoding and
//     re-encoded with RFC 3986 percent-encoding. The space character is
//     encoded as %20 (never as '+'), hexadecimal digits are uppercase and
//     non-ASCII UTF-8 bytes are percent-encoded individually.
//   - Parameters are ordered by decoded name using character code point
//     order (Go string byte order, which is Unicode code point order for
//     valid UTF-8). Parameters sharing a name are ordered by decoded value.
//     The original wire position breaks exact ties, so the result never
//     depends on map iteration or a particular client's ordering habits.
//
// Normalize returns a Query whose Segments expose every stage of the
// process (raw wire text, decoded value, canonical encoded value and
// presence flags). Query/Diff compare two normalized queries segment by
// segment and Diagnose compares the deterministic result against the
// historical url.Values.Encode based normalization used by older MinIO
// releases.
package querynorm

import (
	"net/url"
	"slices"
	"strings"
	"sync"
)

// IssueCode is a stable identifier for a normalization observation.
type IssueCode string

const (
	// IssueMalformedEscape marks a percent-escape that is not followed by
	// two hex digits. The malformed '%' is preserved literally and the
	// segment is still normalized deterministically.
	IssueMalformedEscape IssueCode = "malformed_percent_escape"
	// IssueRawNonASCII marks a name or value containing unescaped UTF-8
	// bytes on the wire.
	IssueRawNonASCII IssueCode = "raw_non_ascii"
	// IssuePlusSpace marks a '+' used to encode a space (form encoding)
	// where the SigV4 canonical form requires %20.
	IssuePlusSpace IssueCode = "plus_encoded_space"
	// IssueEmptyValue marks an explicit "key=" pair with an empty value.
	IssueEmptyValue IssueCode = "empty_value"
	// IssueMissingEquals marks a bare "key" pair without an '=' sign;
	// its value is omitted. It is distinct from an explicit empty string
	// ("key=") in the structured representation even though both render
	// as "key=" in the canonical query string.
	IssueMissingEquals IssueCode = "missing_equals"
	// IssueDuplicateKey marks a key that appears more than once.
	IssueDuplicateKey IssueCode = "duplicate_key"
	// IssueEncodingVariant marks wire encoding that is not the canonical
	// RFC 3986 form (redundant escapes, lowercase hex, '+' spaces, ...).
	IssueEncodingVariant IssueCode = "encoding_variant"
)

const duplicateKeyMessage = "key appears more than once; duplicate values are sorted by value in the canonical string"

// Issue is a single normalization observation attached to a segment.
type Issue struct {
	Code    IssueCode
	Key     string
	Message string
}

// Segment is one query parameter captured at every stage of normalization.
type Segment struct {
	// Position is the 0-based position of the pair among non-empty pairs
	// in the raw query, in wire order.
	Position int

	// RawKey and RawValue are the exact substrings sent on the wire.
	// RawValue is empty for a bare key; use HasEquals to distinguish a
	// missing value ("key") from an explicit empty value ("key=").
	RawKey   string
	RawValue string

	// Key and Value are the form-decoded name and value: '+' becomes a
	// space and "%XY" becomes the byte 0xXY.
	Key   string
	Value string

	// EncodedKey and EncodedValue are the canonical RFC 3986 encodings
	// used in the SigV4 canonical query string.
	EncodedKey   string
	EncodedValue string

	// HasEquals reports whether the raw pair contained an '=' sign.
	HasEquals bool

	// Duplicate reports that another segment shares the decoded Key.
	Duplicate bool
	// DuplicateIndex is the 0-based ordinal of this segment among all
	// segments with the same decoded Key, in raw wire order.
	DuplicateIndex int
	// DuplicateCount is the total number of segments with the same Key.
	DuplicateCount int

	// Issues lists the normalization observations attached to this segment.
	Issues []Issue
}

// CanonicalPair returns the canonical "name=value" fragment. Both an
// explicit empty value ("key=") and a bare key ("key") render as "key=".
func (s Segment) CanonicalPair() string {
	return s.EncodedKey + "=" + s.EncodedValue
}

// Query is the deterministic normalization result for one raw query.
type Query struct {
	// Raw is the original raw query string (without the leading '?').
	Raw string

	// Segments are the parsed parameters in raw wire order.
	Segments []Segment

	// CanonicalSegments are the same segments in canonical sort order
	// (decoded key, then decoded value, then wire position).
	CanonicalSegments []Segment

	// Canonical is the AWS SigV4 canonical query string.
	Canonical string

	// Issues collects every segment issue in raw segment order.
	Issues []Issue
}

// Normalize parses rawQuery (the query part without the leading '?') and
// returns its deterministic SigV4 normalization. It never returns an error:
// malformed escapes are recorded as issues and handled deterministically.
func Normalize(rawQuery string) *Query {
	q := &Query{Raw: rawQuery}

	rawPairs := strings.Split(rawQuery, "&")
	segments := make([]Segment, 0, len(rawPairs))
	keyCounts := make(map[string]int, len(rawPairs))

	position := 0
	for _, pair := range rawPairs {
		// Empty pairs (leading/trailing/consecutive '&') are ignored,
		// matching net/url.ParseQuery.
		if pair == "" {
			continue
		}

		seg := Segment{Position: position}
		position++

		rawKey, rawValue := pair, ""
		if eq := strings.IndexByte(pair, '='); eq >= 0 {
			seg.HasEquals = true
			rawKey = pair[:eq]
			rawValue = pair[eq+1:]
		}
		seg.RawKey = rawKey
		seg.RawValue = rawValue

		keyResult := normalizeComponent(rawKey)
		valueResult := normalizeComponent(rawValue)
		seg.Key = keyResult.decoded
		seg.Value = valueResult.decoded
		seg.EncodedKey = keyResult.encoded
		seg.EncodedValue = valueResult.encoded

		if keyResult.malformedEscapes > 0 {
			seg.Issues = append(seg.Issues, Issue{
				Code: IssueMalformedEscape, Key: seg.Key,
				Message: "invalid percent-escape; the '%' is preserved literally",
			})
		}
		if valueResult.malformedEscapes > 0 {
			seg.Issues = append(seg.Issues, Issue{
				Code: IssueMalformedEscape, Key: seg.Key,
				Message: "invalid percent-escape in value; the '%' is preserved literally",
			})
		}

		switch {
		case !seg.HasEquals:
			seg.Issues = append(seg.Issues, Issue{
				Code: IssueMissingEquals, Key: seg.Key,
				Message: "parameter sent as a bare key without '='; its value is missing",
			})
		case seg.Value == "":
			seg.Issues = append(seg.Issues, Issue{
				Code: IssueEmptyValue, Key: seg.Key,
				Message: "parameter has an explicit empty value (key=)",
			})
		}

		if keyResult.plusAsSpace || valueResult.plusAsSpace {
			seg.Issues = append(seg.Issues, Issue{
				Code: IssuePlusSpace, Key: seg.Key,
				Message: "wire encoding uses '+' for a space; the canonical form uses %20",
			})
		}

		if keyResult.rawNonASCII || valueResult.rawNonASCII {
			seg.Issues = append(seg.Issues, Issue{
				Code: IssueRawNonASCII, Key: seg.Key,
				Message: "name or value contains unescaped non-ASCII UTF-8 bytes",
			})
		}

		if rawKey != seg.EncodedKey || rawValue != seg.EncodedValue {
			seg.Issues = append(seg.Issues, Issue{
				Code: IssueEncodingVariant, Key: seg.Key,
				Message: "wire encoding differs from the canonical RFC 3986 encoding",
			})
		}

		keyCounts[seg.Key]++
		segments = append(segments, seg)
	}

	for i := range segments {
		key := segments[i].Key
		count := keyCounts[key]
		segments[i].DuplicateCount = count
		if count > 1 {
			segments[i].Duplicate = true
			ordinal := 0
			for j := 0; j < i; j++ {
				if segments[j].Key == key {
					ordinal++
				}
			}
			segments[i].DuplicateIndex = ordinal
			segments[i].Issues = append(segments[i].Issues, Issue{
				Code: IssueDuplicateKey, Key: key, Message: duplicateKeyMessage,
			})
		}
	}

	q.Segments = segments

	// Sort an index permutation so the large Segment structs (which carry
	// several strings and a slice) are never swapped repeatedly.
	order := make([]int, len(segments))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(i, j int) int {
		a, b := segments[i], segments[j]
		if a.Key != b.Key {
			if a.Key < b.Key {
				return -1
			}
			return 1
		}
		if a.Value != b.Value {
			if a.Value < b.Value {
				return -1
			}
			return 1
		}
		switch {
		case a.Position < b.Position:
			return -1
		case a.Position > b.Position:
			return 1
		default:
			return 0
		}
	})

	q.CanonicalSegments = make([]Segment, len(segments))
	var canonical strings.Builder
	canonical.Grow(len(q.Raw) + len(segments)*4)
	for canonicalIndex, segmentIndex := range order {
		seg := segments[segmentIndex]
		q.CanonicalSegments[canonicalIndex] = seg
		if canonicalIndex > 0 {
			canonical.WriteByte('&')
		}
		canonical.WriteString(seg.CanonicalPair())
	}
	q.Canonical = canonical.String()

	q.Issues = make([]Issue, 0, len(segments))
	for i := range q.Segments {
		q.Issues = append(q.Issues, q.Segments[i].Issues...)
	}

	return q
}

// Canonical returns the deterministic canonical query string for rawQuery.
// It is a convenience wrapper around Normalize(rawQuery).Canonical.
func Canonical(rawQuery string) string {
	return Normalize(rawQuery).Canonical
}

// NormalizeQuery is an explicit alias for Normalize.
func NormalizeQuery(rawQuery string) *Query { return Normalize(rawQuery) }

// CanonicalQuery is an explicit alias for Canonical.
func CanonicalQuery(rawQuery string) string { return Canonical(rawQuery) }

// LegacyCanonical reproduces the normalization used by MinIO before the
// deterministic normalizer: url.ParseQuery followed by url.Values.Encode
// with the '+' introduced for spaces replaced by "%20". It returns an
// error when ParseQuery rejects the query (malformed escape, semicolon
// separator, parameter limit).
func LegacyCanonical(rawQuery string) (string, error) {
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return "", err
	}
	return strings.ReplaceAll(values.Encode(), "+", "%20"), nil
}

const upperHexDigits = "0123456789ABCDEF"

// EncodeRFC3986 percent-encodes s according to RFC 3986 for a query
// component: only the unreserved characters A-Z, a-z, 0-9, '-', '_', '.'
// and '~' are left unchanged; space is encoded as %20 and every other
// byte as %XY with uppercase hexadecimal digits.
func EncodeRFC3986(s string) string {
	escaped := 0
	for i := 0; i < len(s); i++ {
		if shouldEncodeRFC3986(s[i]) {
			escaped++
		}
	}
	if escaped == 0 {
		return s
	}

	buffer, _ := encodeBufferPool.Get().(*[]byte)
	buf := (*buffer)[:0]
	if cap(buf) < len(s)+2*escaped {
		buf = make([]byte, 0, len(s)+2*escaped)
	}
	for i := 0; i < len(s); i++ {
		appendEncodedByte(&buf, s[i])
	}
	encoded := string(buf)
	*buffer = buf[:0]
	encodeBufferPool.Put(buffer)
	return encoded
}

func shouldEncodeRFC3986(c byte) bool {
	return !isUnreservedByte(c)
}

func isUnreservedByte(c byte) bool {
	switch {
	case 'a' <= c && c <= 'z':
		return true
	case 'A' <= c && c <= 'Z':
		return true
	case '0' <= c && c <= '9':
		return true
	case c == '-' || c == '_' || c == '.' || c == '~':
		return true
	default:
		return false
	}
}

func appendEncodedByte(buf *[]byte, c byte) {
	if isUnreservedByte(c) {
		*buf = append(*buf, c)
		return
	}
	*buf = append(*buf, '%', upperHexDigits[c>>4], upperHexDigits[c&0x0f])
}

// componentResult is the single-pass normalization of one raw key/value
// component.
type componentResult struct {
	decoded          string
	encoded          string
	malformedEscapes int
	plusAsSpace      bool
	rawNonASCII      bool
}

// normalizeComponent decodes the wire component and emits its canonical
// RFC 3986 encoding in one scan, recording the boundary observations the
// caller needs for diagnostics.
func normalizeComponent(raw string) componentResult {
	// Fast path: every byte is an unreserved ASCII character, so the raw
	// text is simultaneously the decoded and canonical form.
	if isPlainUnreserved(raw) {
		return componentResult{decoded: raw, encoded: raw}
	}

	decodeBuffer, _ := decodeBufferPool.Get().(*[]byte)
	decodedBuf := (*decodeBuffer)[:0]
	if cap(decodedBuf) < len(raw) {
		decodedBuf = make([]byte, 0, len(raw))
	}

	encodeBuffer, _ := encodeBufferPool.Get().(*[]byte)
	encodedBuf := (*encodeBuffer)[:0]
	if cap(encodedBuf) < len(raw)*3 {
		encodedBuf = make([]byte, 0, len(raw)*3)
	}

	var result componentResult
	canonicalWire := true
	for i := 0; i < len(raw); {
		c := raw[i]
		switch c {
		case '+':
			decodedBuf = append(decodedBuf, ' ')
			appendEncodedByte(&encodedBuf, ' ')
			result.plusAsSpace = true
			canonicalWire = false
			i++
		case '%':
			if i+2 < len(raw) && isHexDigit(raw[i+1]) && isHexDigit(raw[i+2]) {
				b := unhexDigit(raw[i+1])<<4 | unhexDigit(raw[i+2])
				decodedBuf = append(decodedBuf, b)
				appendEncodedByte(&encodedBuf, b)
				if isUnreservedByte(b) ||
					raw[i+1] != upperHexDigits[b>>4] || raw[i+2] != upperHexDigits[b&0x0f] {
					// Redundant escape of an unreserved byte, or lowercase
					// hex digits: the wire form is not the canonical one.
					canonicalWire = false
				}
				i += 3
			} else {
				decodedBuf = append(decodedBuf, '%')
				appendEncodedByte(&encodedBuf, '%')
				result.malformedEscapes++
				canonicalWire = false
				i++
			}
		default:
			decodedBuf = append(decodedBuf, c)
			appendEncodedByte(&encodedBuf, c)
			if c >= 0x80 {
				result.rawNonASCII = true
			}
			if !isUnreservedByte(c) {
				// A literal non-unreserved byte must be percent-encoded.
				canonicalWire = false
			}
			i++
		}
	}

	result.decoded = string(decodedBuf)
	if canonicalWire {
		// The raw component is already the canonical encoding; reuse the
		// original substring instead of allocating an identical string.
		result.encoded = raw
	} else {
		result.encoded = string(encodedBuf)
	}
	*decodeBuffer = decodedBuf[:0]
	decodeBufferPool.Put(decodeBuffer)
	*encodeBuffer = encodedBuf[:0]
	encodeBufferPool.Put(encodeBuffer)
	return result
}

func isPlainUnreserved(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isUnreservedByte(s[i]) {
			return false
		}
	}
	return true
}

func isHexDigit(c byte) bool {
	return ('0' <= c && c <= '9') ||
		('a' <= c && c <= 'f') ||
		('A' <= c && c <= 'F')
}

func unhexDigit(c byte) byte {
	switch {
	case '0' <= c && c <= '9':
		return c - '0'
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

// decodeBufferPool and encodeBufferPool recycle scratch byte buffers. The
// strings returned to callers are copies, so the buffers are safe to
// reuse.
var (
	decodeBufferPool = sync.Pool{
		New: func() any {
			buf := make([]byte, 0, 128)
			return &buf
		},
	}
	encodeBufferPool = sync.Pool{
		New: func() any {
			buf := make([]byte, 0, 256)
			return &buf
		},
	}
)
