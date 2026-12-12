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
	"sort"
	"sync"
	"time"
)

const maxRetainedViolations = 100000

// Violation records an object that was observed outside the permitted
// residency boundary.
type Violation struct {
	At     time.Time
	Object string
	Target string
	Region string
	Reason string
}

// Status is a point-in-time compliance summary.
type Status struct {
	Window             time.Duration
	WindowStart        time.Time
	WindowComplete     bool
	Violations         int
	BlockedPlacements  uint64
	LastViolation      time.Time
	CompliantForWindow bool
}

// Monitor keeps a bounded, concurrency-safe sliding audit window. Blocked
// placements are counted separately: they are prevented writes, not residency
// violations.
type Monitor struct {
	mu                sync.Mutex
	now               func() time.Time
	window            time.Duration
	startedAt         time.Time
	violations        []Violation
	blockedPlacements uint64
}

// NewMonitor creates a monitor using the process clock.
func NewMonitor(window time.Duration) *Monitor {
	return newMonitor(window, time.Now)
}

func newMonitor(window time.Duration, now func() time.Time) *Monitor {
	if window <= 0 {
		window = DefaultComplianceWindow
	}
	if now == nil {
		now = time.Now
	}
	return &Monitor{
		now:       now,
		window:    window,
		startedAt: now(),
	}
}

// Window returns the audit retention window.
func (m *Monitor) Window() time.Duration {
	if m == nil {
		return DefaultComplianceWindow
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.window
}

// RecordViolation records an actual residency violation.
func (m *Monitor) RecordViolation(v Violation) {
	if m == nil {
		return
	}
	if v.At.IsZero() {
		v.At = m.now()
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.violations = append(m.violations, v)
	sort.SliceStable(m.violations, func(i, j int) bool {
		return m.violations[i].At.Before(m.violations[j].At)
	})
	if len(m.violations) > maxRetainedViolations {
		m.violations = append([]Violation(nil), m.violations[len(m.violations)-maxRetainedViolations:]...)
	}
}

// RecordBlockedPlacement counts a target rejected before data was written.
func (m *Monitor) RecordBlockedPlacement() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.blockedPlacements++
	m.mu.Unlock()
}

// Status returns the compliance state for the configured sliding window.
func (m *Monitor) Status() Status {
	if m == nil {
		return Status{Window: DefaultComplianceWindow, WindowComplete: true, CompliantForWindow: true}
	}

	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()

	start := now.Add(-m.window)
	m.pruneLocked(now)

	status := Status{
		Window:            m.window,
		WindowStart:       start,
		WindowComplete:    !now.Before(m.startedAt.Add(m.window)),
		Violations:        len(m.violations),
		BlockedPlacements: m.blockedPlacements,
	}
	if len(m.violations) != 0 {
		status.LastViolation = m.violations[len(m.violations)-1].At
	}
	status.CompliantForWindow = status.WindowComplete && status.Violations == 0
	return status
}

// Violations returns a copy of the violations currently inside the window.
func (m *Monitor) Violations() []Violation {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked(m.now())
	return append([]Violation(nil), m.violations...)
}

func (m *Monitor) pruneLocked(now time.Time) {
	cutoff := now.Add(-m.window)
	i := 0
	for i < len(m.violations) && !m.violations[i].At.After(cutoff) {
		i++
	}
	if i == 0 {
		return
	}
	copy(m.violations, m.violations[i:])
	m.violations = m.violations[:len(m.violations)-i]
}
