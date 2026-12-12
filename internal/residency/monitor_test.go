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
	"sync"
	"testing"
	"time"
)

func TestMonitorContinuousWeek(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	monitor := newMonitor(7*24*time.Hour, func() time.Time { return now })

	if status := monitor.Status(); status.WindowComplete || status.CompliantForWindow {
		t.Fatalf("a fresh monitor cannot claim a complete compliance window: %+v", status)
	}

	now = now.Add(7 * 24 * time.Hour)
	status := monitor.Status()
	if !status.WindowComplete || !status.CompliantForWindow || status.Violations != 0 {
		t.Fatalf("clean week status = %+v", status)
	}
}

func TestMonitorViolationExpiresFromWindow(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	monitor := newMonitor(7*24*time.Hour, func() time.Time { return now })

	monitor.RecordViolation(Violation{
		At:     now,
		Object: "bucket/object",
		Region: "eu-west-1",
	})
	now = now.Add(6 * 24 * time.Hour)
	if status := monitor.Status(); status.Violations != 1 || status.CompliantForWindow {
		t.Fatalf("violation must still be visible: %+v", status)
	}

	now = now.Add(24 * time.Hour)
	if status := monitor.Status(); status.Violations != 0 || !status.CompliantForWindow {
		t.Fatalf("violation must leave the sliding window: %+v", status)
	}
}

func TestMonitorConcurrentSafe(t *testing.T) {
	monitor := NewMonitor(time.Hour)
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			monitor.RecordBlockedPlacement()
		}()
		go func() {
			defer wg.Done()
			_ = monitor.Status()
		}()
	}
	wg.Wait()
	if got := monitor.Status().BlockedPlacements; got != 64 {
		t.Fatalf("blocked placements = %d, want 64", got)
	}
}
