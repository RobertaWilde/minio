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
	"testing"
	"time"
)

func TestPolicyPermit(t *testing.T) {
	policy, err := NewPolicy(Config{
		AllowedRegions: []string{" US-EAST-1 ", "eu-central-1"},
		DeniedRegions:  []string{"ap-south-1"},
		MaxLatency:     10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := policy.Permit("us-east-1"); err != nil {
		t.Fatalf("allow-listed region rejected: %v", err)
	}
	if err := policy.Permit("ap-south-1"); !errors.Is(err, ErrRegionNotAllowed) {
		t.Fatalf("denied region error = %v, want ErrRegionNotAllowed", err)
	}
	if err := policy.Permit("us-west-2"); !errors.Is(err, ErrRegionNotAllowed) {
		t.Fatalf("non-allow-listed region error = %v, want ErrRegionNotAllowed", err)
	}
	if err := policy.Permit(""); !errors.Is(err, ErrUnknownRegion) {
		t.Fatalf("unknown region error = %v, want ErrUnknownRegion", err)
	}
	if got := policy.MaxLatency(); got != MaxReplicationLatency {
		t.Fatalf("max latency = %v, want hard cap %v", got, MaxReplicationLatency)
	}
}

func TestPolicyDenyOnly(t *testing.T) {
	policy, err := NewPolicy(Config{DeniedRegions: []string{"eu-west-1"}})
	if err != nil {
		t.Fatal(err)
	}
	if !policy.Enabled() {
		t.Fatal("deny-list policy must be enabled")
	}
	if err := policy.Permit("us-east-1"); err != nil {
		t.Fatal(err)
	}
	if err := policy.Permit("eu-west-1"); !errors.Is(err, ErrRegionNotAllowed) {
		t.Fatalf("denied region error = %v", err)
	}
}

func TestPolicyDisabled(t *testing.T) {
	policy, err := NewPolicy(Config{})
	if err != nil {
		t.Fatal(err)
	}
	if policy.Enabled() {
		t.Fatal("empty policy must be disabled")
	}
	if err := policy.Permit(""); err != nil {
		t.Fatalf("disabled policy must permit unknown regions: %v", err)
	}
}

func TestPolicyRejectsContradiction(t *testing.T) {
	if _, err := NewPolicy(Config{
		AllowedRegions: []string{"us-east-1"},
		DeniedRegions:  []string{"US-EAST-1"},
	}); err == nil {
		t.Fatal("overlapping allow and deny lists must be rejected")
	}
}
