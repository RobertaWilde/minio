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

package residency

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	// MaxReplicationLatency is the hard upper bound for a replication
	// operation covered by a residency policy. A larger configured value is
	// clamped to this limit.
	MaxReplicationLatency = 5 * time.Second

	// DefaultComplianceWindow is the retention window used to prove that no
	// residency violation occurred for a continuous week.
	DefaultComplianceWindow = 7 * 24 * time.Hour
)

var (
	// ErrRegionNotAllowed is returned when a target region is explicitly
	// denied or is absent from an allow-list.
	ErrRegionNotAllowed = errors.New("region is not allowed by the data residency policy")

	// ErrUnknownRegion is returned when a policy is enabled but a target does
	// not expose any verifiable region. Unknown placement is treated as
	// non-compliant by default.
	ErrUnknownRegion = errors.New("target region is unknown")

	// ErrNoEligibleTargets is returned when every configured target is
	// outside the residency policy.
	ErrNoEligibleTargets = errors.New("no residency-compliant replication target")

	// ErrLatencyExceeded is returned when the replication latency budget is
	// exhausted before any target completes.
	ErrLatencyExceeded = errors.New("replication latency budget exceeded")
)

// Config controls residency enforcement. An empty allow-list and deny-list
// disables enforcement, preserving the existing MinIO behavior unless the
// operator opts in.
type Config struct {
	AllowedRegions   []string
	DeniedRegions    []string
	AllowUnknown     bool
	MaxLatency       time.Duration
	ComplianceWindow time.Duration
}

// Policy is an immutable region residency policy.
type Policy struct {
	allowed          map[string]struct{}
	denied           map[string]struct{}
	allowUnknown     bool
	maxLatency       time.Duration
	complianceWindow time.Duration
	enabled          bool
}

// NewPolicy validates and constructs a residency policy. Durations are
// normalized to safe defaults and the latency budget can never exceed
// MaxReplicationLatency.
func NewPolicy(cfg Config) (*Policy, error) {
	allowed, err := normalizeRegions(cfg.AllowedRegions)
	if err != nil {
		return nil, fmt.Errorf("allowed regions: %w", err)
	}
	denied, err := normalizeRegions(cfg.DeniedRegions)
	if err != nil {
		return nil, fmt.Errorf("denied regions: %w", err)
	}
	for region := range allowed {
		if _, ok := denied[region]; ok {
			return nil, fmt.Errorf("region %q is both allowed and denied", region)
		}
	}

	maxLatency := cfg.MaxLatency
	if maxLatency <= 0 {
		maxLatency = MaxReplicationLatency
	}
	if maxLatency > MaxReplicationLatency {
		maxLatency = MaxReplicationLatency
	}

	window := cfg.ComplianceWindow
	if window <= 0 {
		window = DefaultComplianceWindow
	}

	return &Policy{
		allowed:          allowed,
		denied:           denied,
		allowUnknown:     cfg.AllowUnknown,
		maxLatency:       maxLatency,
		complianceWindow: window,
		enabled:          len(allowed) != 0 || len(denied) != 0,
	}, nil
}

func normalizeRegions(regions []string) (map[string]struct{}, error) {
	out := make(map[string]struct{}, len(regions))
	for _, region := range regions {
		region = NormalizeRegion(region)
		if region == "" {
			return nil, errors.New("region cannot be empty")
		}
		out[region] = struct{}{}
	}
	return out, nil
}

// NormalizeRegion is the canonical form used by all residency checks.
func NormalizeRegion(region string) string {
	return strings.ToLower(strings.TrimSpace(region))
}

// Enabled reports whether the policy constrains placement.
func (p *Policy) Enabled() bool {
	return p != nil && p.enabled
}

// MaxLatency returns the replication latency budget.
func (p *Policy) MaxLatency() time.Duration {
	if p == nil || p.maxLatency <= 0 {
		return MaxReplicationLatency
	}
	return p.maxLatency
}

// ComplianceWindow returns the audit retention window.
func (p *Policy) ComplianceWindow() time.Duration {
	if p == nil || p.complianceWindow <= 0 {
		return DefaultComplianceWindow
	}
	return p.complianceWindow
}

// Permit returns nil only when the region is compliant with the policy.
func (p *Policy) Permit(region string) error {
	if !p.Enabled() {
		return nil
	}

	region = NormalizeRegion(region)
	if region == "" {
		if p.allowUnknown {
			return nil
		}
		return ErrUnknownRegion
	}
	if _, ok := p.denied[region]; ok {
		return fmt.Errorf("%w: %s", ErrRegionNotAllowed, region)
	}
	if len(p.allowed) != 0 {
		if _, ok := p.allowed[region]; !ok {
			return fmt.Errorf("%w: %s", ErrRegionNotAllowed, region)
		}
	}
	return nil
}

// Allowed is the boolean form of Permit.
func (p *Policy) Allowed(region string) bool {
	return p.Permit(region) == nil
}

// Regions returns a sorted snapshot of the configured lists. It is primarily
// useful for status output and diagnostics.
func (p *Policy) Regions() (allowed, denied []string) {
	if p == nil {
		return nil, nil
	}
	allowed = make([]string, 0, len(p.allowed))
	for region := range p.allowed {
		allowed = append(allowed, region)
	}
	denied = make([]string, 0, len(p.denied))
	for region := range p.denied {
		denied = append(denied, region)
	}
	sort.Strings(allowed)
	sort.Strings(denied)
	return allowed, denied
}
