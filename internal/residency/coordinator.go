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
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Target is one possible replication destination.
type Target struct {
	ID        string
	Region    string
	Priority  int
	Replicate func(context.Context) error
	// Verify, when set, is called after Replicate succeeds. The returned
	// region must match Region and remain permitted by the policy. This is
	// the post-write assertion that prevents a mislabelled endpoint from
	// silently placing data outside the residency boundary.
	Verify func(context.Context) (string, error)
}

// Attempt records one target decision.
type Attempt struct {
	Target   string
	Region   string
	Started  bool
	Skipped  bool
	TimedOut bool
	At       time.Time
	Duration time.Duration
	Err      error
}

// Result summarizes a coordinated replication request.
type Result struct {
	Object   string
	Target   string
	Region   string
	Attempts []Attempt
	Degraded bool
	TimedOut bool
	Err      error
}

// OK reports whether at least one compliant copy completed and passed
// post-write verification.
func (r Result) OK() bool {
	return r.Err == nil && r.Region != ""
}

type flight struct {
	done    chan struct{}
	waiters int
	result  Result
}

// Coordinator applies a residency policy to concurrent replication requests.
// Requests for the same object/version are coalesced: one copy is attempted
// and all callers receive the same result. This makes retries idempotent and
// prevents concurrent workers from racing for the same destination.
type Coordinator struct {
	policy  *Policy
	monitor *Monitor
	now     func() time.Time

	mu       sync.Mutex
	inflight map[string]*flight
}

// NewCoordinator constructs a coordinator. A nil monitor is replaced with an
// internal monitor so blocked placements are still observable.
func NewCoordinator(policy *Policy, monitor *Monitor) *Coordinator {
	if policy == nil {
		var err error
		policy, err = NewPolicy(Config{})
		if err != nil {
			panic(err)
		}
	}
	if monitor == nil {
		monitor = NewMonitor(policy.ComplianceWindow())
	}
	return &Coordinator{
		policy:   policy,
		monitor:  monitor,
		now:      time.Now,
		inflight: make(map[string]*flight),
	}
}

// Monitor returns the audit monitor used by the coordinator.
func (c *Coordinator) Monitor() *Monitor {
	if c == nil {
		return nil
	}
	return c.monitor
}

// Replicate applies the policy and replicates to every permitted target. All
// permitted targets are attempted concurrently under one latency budget. A
// failed region degrades the result while successful regions still complete.
func (c *Coordinator) Replicate(ctx context.Context, object string, targets []Target) Result {
	object = strings.TrimSpace(object)
	if object == "" {
		return Result{Err: errors.New("residency: object identity is required")}
	}
	if ctx == nil {
		ctx = context.Background()
	}

	c.mu.Lock()
	if f, ok := c.inflight[object]; ok {
		f.waiters++
		c.mu.Unlock()
		select {
		case <-f.done:
			return f.result
		case <-ctx.Done():
			return Result{Object: object, Err: ctx.Err()}
		}
	}
	f := &flight{done: make(chan struct{})}
	c.inflight[object] = f
	c.mu.Unlock()

	result := c.replicate(ctx, object, targets)

	c.mu.Lock()
	f.result = result
	delete(c.inflight, object)
	close(f.done)
	c.mu.Unlock()
	return result
}

func (c *Coordinator) replicate(ctx context.Context, object string, targets []Target) Result {
	result := Result{Object: object}
	seen := make(map[string]struct{}, len(targets))
	eligible := make([]Target, 0, len(targets))

	for _, target := range targets {
		target.ID = strings.TrimSpace(target.ID)
		if target.ID == "" {
			target.ID = NormalizeRegion(target.Region)
		}
		if target.ID == "" {
			result.Attempts = append(result.Attempts, Attempt{
				Skipped: true,
				Err:     errors.New("residency: target identity is required"),
			})
			result.Degraded = true
			continue
		}
		if _, ok := seen[target.ID]; ok {
			result.Attempts = append(result.Attempts, Attempt{
				Target:  target.ID,
				Region:  target.Region,
				Skipped: true,
				Err:     errors.New("residency: duplicate target"),
			})
			result.Degraded = true
			continue
		}
		seen[target.ID] = struct{}{}

		if err := c.policy.Permit(target.Region); err != nil {
			result.Attempts = append(result.Attempts, Attempt{
				Target:  target.ID,
				Region:  target.Region,
				Skipped: true,
				At:      c.now(),
				Err:     err,
			})
			result.Degraded = true
			c.monitor.RecordBlockedPlacement()
			continue
		}
		if target.Replicate == nil {
			result.Attempts = append(result.Attempts, Attempt{
				Target:  target.ID,
				Region:  target.Region,
				Skipped: true,
				At:      c.now(),
				Err:     errors.New("residency: target replication function is nil"),
			})
			result.Degraded = true
			continue
		}
		eligible = append(eligible, target)
	}

	if len(eligible) == 0 {
		result.Err = ErrNoEligibleTargets
		result.Degraded = true
		return result
	}
	sort.Slice(eligible, func(i, j int) bool {
		if eligible[i].Priority != eligible[j].Priority {
			return eligible[i].Priority < eligible[j].Priority
		}
		if NormalizeRegion(eligible[i].Region) != NormalizeRegion(eligible[j].Region) {
			return NormalizeRegion(eligible[i].Region) < NormalizeRegion(eligible[j].Region)
		}
		return eligible[i].ID < eligible[j].ID
	})

	runCtx, cancel := context.WithTimeout(ctx, c.policy.MaxLatency())
	defer cancel()

	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		attempts = make([]Attempt, 0, len(eligible))
		success  *Attempt
	)
	done := make(chan struct{})
	for _, target := range eligible {
		target := target
		wg.Add(1)
		go func() {
			defer wg.Done()
			started := c.now()
			err := target.Replicate(runCtx)
			attempt := Attempt{
				Target:   target.ID,
				Region:   target.Region,
				Started:  true,
				At:       started,
				Duration: c.now().Sub(started),
				Err:      err,
			}
			if err == nil && target.Verify != nil {
				actual, verifyErr := target.Verify(runCtx)
				actual = NormalizeRegion(actual)
				if verifyErr != nil {
					attempt.Err = fmt.Errorf("verify replicated placement: %w", verifyErr)
				} else if actual != NormalizeRegion(target.Region) {
					attempt.Err = fmt.Errorf("replicated placement region %q does not match target region %q", actual, target.Region)
					c.monitor.RecordViolation(Violation{
						At:     c.now(),
						Object: object,
						Target: target.ID,
						Region: actual,
						Reason: "post-write region mismatch",
					})
				} else if err := c.policy.Permit(actual); err != nil {
					attempt.Err = fmt.Errorf("post-write residency check: %w", err)
					c.monitor.RecordViolation(Violation{
						At:     c.now(),
						Object: object,
						Target: target.ID,
						Region: actual,
						Reason: "post-write region is not permitted",
					})
				}
			}

			mu.Lock()
			attempts = append(attempts, attempt)
			if attempt.Err == nil && success == nil {
				copy := attempt
				success = &copy
			}
			mu.Unlock()
		}()
	}
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-runCtx.Done():
		result.TimedOut = true
	}

	mu.Lock()
	result.Attempts = append(result.Attempts, attempts...)
	if success != nil {
		result.Target = success.Target
		result.Region = success.Region
	}
	mu.Unlock()

	if result.TimedOut {
		completed := make(map[string]struct{}, len(result.Attempts))
		for _, attempt := range result.Attempts {
			completed[attempt.Target] = struct{}{}
		}
		for _, target := range eligible {
			if _, ok := completed[target.ID]; ok {
				continue
			}
			result.Attempts = append(result.Attempts, Attempt{
				Target:   target.ID,
				Region:   target.Region,
				Started:  true,
				TimedOut: true,
				At:       c.now(),
				Err:      ErrLatencyExceeded,
			})
		}
	}

	sort.Slice(result.Attempts, func(i, j int) bool {
		if result.Attempts[i].Target != result.Attempts[j].Target {
			return result.Attempts[i].Target < result.Attempts[j].Target
		}
		return result.Attempts[i].At.Before(result.Attempts[j].At)
	})
	for _, attempt := range result.Attempts {
		if attempt.Skipped || attempt.TimedOut || attempt.Err != nil {
			result.Degraded = true
			break
		}
	}
	if result.TimedOut {
		result.Degraded = true
	}

	if result.Region == "" {
		if result.TimedOut {
			result.Err = ErrLatencyExceeded
		} else {
			result.Err = errors.New("residency: all compliant replication targets failed")
		}
	}
	return result
}
