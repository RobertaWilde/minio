package querynorm

import (
	"fmt"
	"sort"
	"strings"
)

// DiffKind classifies a single segment-level difference.
type DiffKind string

const (
	// DiffOnlyInFirst means the segment exists only in the first query.
	DiffOnlyInFirst DiffKind = "only_in_first"
	// DiffOnlyInSecond means the segment exists only in the second query.
	DiffOnlyInSecond DiffKind = "only_in_second"
	// DiffKeyMismatch means aligned positions carry different names.
	DiffKeyMismatch DiffKind = "key_mismatch"
	// DiffValueMismatch means aligned positions share a name but the
	// decoded values differ.
	DiffValueMismatch DiffKind = "value_mismatch"
	// DiffPresenceMismatch means the same name/value pair differs in
	// whether the raw pair contained '=' ("key=" versus bare "key").
	DiffPresenceMismatch DiffKind = "equals_presence_mismatch"
	// DiffDuplicateOrder means the same duplicate name/value multiset is
	// present but the values are emitted in a different order.
	DiffDuplicateOrder DiffKind = "duplicate_value_order"
	// DiffLegacyParserFailed means the historical parser rejected the
	// query, so a legacy comparison could not be produced.
	DiffLegacyParserFailed DiffKind = "legacy_parser_failed"
)

// SegmentDiff is one position in a segment-by-segment comparison.
type SegmentDiff struct {
	// Index is the aligned position (0-based) in the compared sequences.
	Index int
	// Kind is the stable difference classification.
	Kind DiffKind
	// Key is the decoded parameter name when known.
	Key string
	// First is the segment from the first side (nil when absent there).
	First *Segment
	// Second is the segment from the second side (nil when absent there).
	Second *Segment
	// Message is a human-readable explanation.
	Message string
}

// Report is the structured result of comparing two normalized queries.
type Report struct {
	// Equal is true when every aligned segment is structurally identical
	// (decoded key, decoded value and '=' presence).
	Equal bool
	// CanonicalEqual is true when both queries produce the same canonical
	// query string. Two queries can be CanonicalEqual while differing in
	// '=' presence or wire encoding.
	CanonicalEqual bool
	// Diffs lists the segment-level differences in aligned order.
	Diffs []SegmentDiff
}

// Diff compares two normalized queries segment by segment in canonical
// order. Use DiffQueries to normalize raw query strings first.
func Diff(first, second *Query) *Report {
	if first == nil {
		first = &Query{}
	}
	if second == nil {
		second = &Query{}
	}
	return compareSegments(first.CanonicalSegments, second.CanonicalSegments)
}

// DiffQueries normalizes both raw queries and compares their canonical
// segment sequences.
func DiffQueries(firstRaw, secondRaw string) *Report {
	return Diff(Normalize(firstRaw), Normalize(secondRaw))
}

// compareSegments aligns two ordered segment sequences position by
// position and classifies every difference.
func compareSegments(first, second []Segment) *Report {
	report := &Report{CanonicalEqual: canonicalSequenceEqual(first, second)}

	length := len(first)
	if len(second) > length {
		length = len(second)
	}

	for i := 0; i < length; i++ {
		var sa, sb *Segment
		if i < len(first) {
			sa = &first[i]
		}
		if i < len(second) {
			sb = &second[i]
		}

		switch {
		case sa == nil:
			report.Diffs = append(report.Diffs, SegmentDiff{
				Index: i, Kind: DiffOnlyInSecond, Key: sb.Key, Second: sb,
				Message: fmt.Sprintf("position %d: parameter %q is present only in the second query", i, sb.Key),
			})
		case sb == nil:
			report.Diffs = append(report.Diffs, SegmentDiff{
				Index: i, Kind: DiffOnlyInFirst, Key: sa.Key, First: sa,
				Message: fmt.Sprintf("position %d: parameter %q is present only in the first query", i, sa.Key),
			})
		case sa.Key != sb.Key:
			report.Diffs = append(report.Diffs, SegmentDiff{
				Index: i, Kind: DiffKeyMismatch, Key: sa.Key, First: sa, Second: sb,
				Message: fmt.Sprintf("position %d: key %q versus %q", i, sa.Key, sb.Key),
			})
		case sa.Value != sb.Value:
			kind, message := classifyValueDifference(first, second, i)
			report.Diffs = append(report.Diffs, SegmentDiff{
				Index: i, Kind: kind, Key: sa.Key, First: sa, Second: sb,
				Message: message,
			})
		case sa.HasEquals != sb.HasEquals:
			presenceA, presenceB := "with '='", "without '='"
			if !sa.HasEquals {
				presenceA, presenceB = "without '='", "with '='"
			}
			report.Diffs = append(report.Diffs, SegmentDiff{
				Index: i, Kind: DiffPresenceMismatch, Key: sa.Key, First: sa, Second: sb,
				Message: fmt.Sprintf("parameter %q value %q is %s on the first side and %s on the second", sa.Key, sa.Value, presenceA, presenceB),
			})
		}
	}

	report.Equal = len(report.Diffs) == 0
	return report
}

// classifyValueDifference distinguishes a genuine value change from a
// duplicate-key ordering difference where the same value multiset is
// emitted in another order.
func classifyValueDifference(first, second []Segment, index int) (DiffKind, string) {
	key := first[index].Key
	groupFirst := contiguousKeyGroup(first, index)
	groupSecond := contiguousKeyGroup(second, index)

	if len(groupFirst) > 1 && sameValueMultiset(groupFirst, groupSecond) {
		return DiffDuplicateOrder, fmt.Sprintf(
			"duplicate key %q emits values in order %v on the first side and %v on the second; the SigV4 canonical order sorts values",
			key, segmentValues(groupFirst), segmentValues(groupSecond))
	}

	return DiffValueMismatch, fmt.Sprintf("key %q has value %q on the first side and %q on the second",
		key, first[index].Value, second[index].Value)
}

func contiguousKeyGroup(segments []Segment, index int) []Segment {
	key := segments[index].Key
	start := index
	for start > 0 && segments[start-1].Key == key {
		start--
	}
	end := index + 1
	for end < len(segments) && segments[end].Key == key {
		end++
	}
	return segments[start:end]
}

func sameValueMultiset(a, b []Segment) bool {
	if len(a) != len(b) {
		return false
	}
	valuesA := segmentValues(a)
	valuesB := segmentValues(b)
	sort.Strings(valuesA)
	sort.Strings(valuesB)
	for i := range valuesA {
		if valuesA[i] != valuesB[i] {
			return false
		}
	}
	return true
}

func segmentValues(segments []Segment) []string {
	values := make([]string, len(segments))
	for i := range segments {
		values[i] = segments[i].Value
	}
	return values
}

func canonicalSequenceEqual(first, second []Segment) bool {
	if len(first) != len(second) {
		return false
	}
	for i := range first {
		if first[i].CanonicalPair() != second[i].CanonicalPair() {
			return false
		}
	}
	return true
}

// String renders the report as stable, line-oriented text suitable for
// logs and diagnostics.
func (r *Report) String() string {
	if r == nil || len(r.Diffs) == 0 {
		return "normalized queries match segment by segment"
	}
	var builder strings.Builder
	for i, diff := range r.Diffs {
		fmt.Fprintf(&builder, "%d. [%s] %s\n", i+1, diff.Kind, diff.Message)
	}
	return strings.TrimRight(builder.String(), "\n")
}

// Diagnosis compares the deterministic normalization of one raw query
// with the historical MinIO normalization (url.Values.Encode plus the
// '+' -> "%20" replacement). It is the inconsistency diagnostic used when
// a signature verification fails across clients.
type Diagnosis struct {
	// Raw is the diagnosed raw query string.
	Raw string
	// Query is the deterministic normalization result.
	Query *Query
	// LegacyCanonical is the canonical string the pre-change code would
	// have produced.
	LegacyCanonical string
	// LegacyAvailable is false when net/url rejected the raw query.
	LegacyAvailable bool
	// Divergent reports whether legacy and deterministic canonical
	// strings differ.
	Divergent bool
	// Report is the segment-by-segment comparison between the legacy
	// ordering (keys sorted, duplicate values in wire order) and the
	// deterministic canonical ordering (keys and values sorted).
	Report *Report
	// Risks lists every normalization observation on the query.
	Risks []Issue
}

// Diagnose normalizes rawQuery deterministically and compares it with the
// historical normalization, returning a structured diagnosis.
func Diagnose(rawQuery string) *Diagnosis {
	query := Normalize(rawQuery)
	diagnosis := &Diagnosis{
		Raw:   rawQuery,
		Query: query,
	}
	diagnosis.Risks = query.Issues

	legacy, err := LegacyCanonical(rawQuery)
	if err != nil {
		diagnosis.Report = &Report{
			CanonicalEqual: false,
			Diffs: []SegmentDiff{{
				Index:   -1,
				Kind:    DiffLegacyParserFailed,
				Message: fmt.Sprintf("legacy url.ParseQuery rejected the query: %v", err),
			}},
		}
		return diagnosis
	}

	diagnosis.LegacyCanonical = legacy
	diagnosis.LegacyAvailable = true
	diagnosis.Divergent = legacy != query.Canonical

	// Reconstruct the legacy emission order from the parsed segments:
	// url.Values.Encode sorts keys only and preserves the parsed value
	// order inside each key.
	legacyOrdered := make([]Segment, len(query.Segments))
	copy(legacyOrdered, query.Segments)
	sort.SliceStable(legacyOrdered, func(i, j int) bool {
		return legacyOrdered[i].Key < legacyOrdered[j].Key
	})

	diagnosis.Report = compareSegments(legacyOrdered, query.CanonicalSegments)
	return diagnosis
}

// String renders the full diagnosis as stable, line-oriented text.
func (d *Diagnosis) String() string {
	if d == nil {
		return "<nil diagnosis>"
	}
	var builder strings.Builder
	fmt.Fprintf(&builder, "query normalization diagnosis for %q", d.Raw)
	fmt.Fprintf(&builder, "\ndeterministic canonical: %s", d.Query.Canonical)
	if d.LegacyAvailable {
		fmt.Fprintf(&builder, "\nlegacy canonical:        %s", d.LegacyCanonical)
		fmt.Fprintf(&builder, "\ndivergent: %t", d.Divergent)
	} else {
		builder.WriteString("\nlegacy canonical:        unavailable (query rejected by url.ParseQuery)")
	}
	if len(d.Risks) > 0 {
		builder.WriteString("\nobservations:")
		for _, risk := range d.Risks {
			fmt.Fprintf(&builder, "\n  - %s (key=%q): %s", risk.Code, risk.Key, risk.Message)
		}
	}
	if d.Report != nil && len(d.Report.Diffs) > 0 {
		builder.WriteString("\nsegment differences:")
		for _, diff := range d.Report.Diffs {
			fmt.Fprintf(&builder, "\n  - [%s] %s", diff.Kind, diff.Message)
		}
	} else {
		builder.WriteString("\nsegment comparison: identical")
	}
	return builder.String()
}
