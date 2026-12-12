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
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testPolicy(t *testing.T, latency time.Duration) *Policy {
	t.Helper()
	policy, err := NewPolicy(Config{
		AllowedRegions: []string{"us-east-1", "eu-central-1"},
		DeniedRegions:  []string{"ap-south-1"},
		MaxLatency:     latency,
	})
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func TestCoordinatorNeverInvokesDeniedRegion(t *testing.T) {
	policy := testPolicy(t, time.Second)
	monitor := NewMonitor(time.Hour)
	coordinator := NewCoordinator(policy, monitor)

	var deniedCalls atomic.Int64
	result := coordinator.Replicate(context.Background(), "bucket/object/v1", []Target{
		{
			ID:     "denied",
			Region: "ap-south-1",
			Replicate: func(context.Context) error {
				deniedCalls.Add(1)
				return nil
			},
		},
		{
			ID:     "allowed",
			Region: "us-east-1",
			Replicate: func(context.Context) error {
				return nil
			},
		},
	})

	if !result.OK() {
		t.Fatalf("result = %+v", result)
	}
	if deniedCalls.Load() != 0 {
		t.Fatalf("denied target was invoked %d times", deniedCalls.Load())
	}
	if !result.Degraded {
		t.Fatal("blocked target must mark the result as degraded")
	}
	if got := monitor.Status().BlockedPlacements; got != 1 {
		t.Fatalf("blocked placements = %d, want 1", got)
	}
}

func TestCoordinatorRegionFailureDegrades(t *testing.T) {
	coordinator := NewCoordinator(testPolicy(t, time.Second), nil)
	result := coordinator.Replicate(context.Background(), "bucket/object/v1", []Target{
		{
			ID:     "down",
			Region: "us-east-1",
			Replicate: func(context.Context) error {
				return errors.New("region unavailable")
			},
		},
		{
			ID:     "up",
			Region: "eu-central-1",
			Replicate: func(context.Context) error {
				return nil
			},
		},
	})

	if !result.OK() || result.Region != "eu-central-1" {
		t.Fatalf("result = %+v", result)
	}
	if !result.Degraded {
		t.Fatal("one failed region must mark the result as degraded")
	}
}

func TestCoordinatorLatencyBudget(t *testing.T) {
	coordinator := NewCoordinator(testPolicy(t, 25*time.Millisecond), nil)
	start := time.Now()
	result := coordinator.Replicate(context.Background(), "bucket/object/v1", []Target{
		{
			ID:     "slow",
			Region: "us-east-1",
			Replicate: func(ctx context.Context) error {
				<-ctx.Done()
				return ctx.Err()
			},
		},
	})
	elapsed := time.Since(start)

	if !result.TimedOut || !errors.Is(result.Err, ErrLatencyExceeded) {
		t.Fatalf("result = %+v", result)
	}
	if elapsed > 250*time.Millisecond {
		t.Fatalf("latency budget was not enforced, elapsed %v", elapsed)
	}
}

func TestCoordinatorPostWriteVerification(t *testing.T) {
	monitor := NewMonitor(7 * 24 * time.Hour)
	coordinator := NewCoordinator(testPolicy(t, time.Second), monitor)
	result := coordinator.Replicate(context.Background(), "bucket/object/v1", []Target{
		{
			ID:     "mislabelled",
			Region: "us-east-1",
			Replicate: func(context.Context) error {
				return nil
			},
			Verify: func(context.Context) (string, error) {
				return "ap-south-1", nil
			},
		},
	})

	if result.OK() {
		t.Fatalf("post-write mismatch must fail: %+v", result)
	}
	if got := monitor.Status().Violations; got != 1 {
		t.Fatalf("violations = %d, want 1", got)
	}
}

func TestCoordinatorConcurrentRequestsAreCoalesced(t *testing.T) {
	coordinator := NewCoordinator(testPolicy(t, time.Second), nil)
	var calls atomic.Int64
	release := make(chan struct{})
	entered := make(chan struct{})
	targets := []Target{{
		ID:     "us",
		Region: "us-east-1",
		Replicate: func(context.Context) error {
			calls.Add(1)
			close(entered)
			<-release
			return nil
		},
	}}

	first := make(chan Result, 1)
	go func() {
		first <- coordinator.Replicate(context.Background(), "bucket/object/v1", targets)
	}()
	<-entered

	second := make(chan Result, 1)
	go func() {
		second <- coordinator.Replicate(context.Background(), "bucket/object/v1", targets)
	}()
	for {
		coordinator.mu.Lock()
		waiters := coordinator.inflight["bucket/object/v1"].waiters
		coordinator.mu.Unlock()
		if waiters == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	close(release)

	if got := calls.Load(); got != 1 {
		t.Fatalf("target replicated %d times, want 1", got)
	}
	if result := <-first; !result.OK() {
		t.Fatalf("first result = %+v", result)
	}
	if result := <-second; !result.OK() {
		t.Fatalf("second result = %+v", result)
	}
}

func TestCoordinatorConcurrentDifferentObjects(t *testing.T) {
	coordinator := NewCoordinator(testPolicy(t, time.Second), nil)
	var calls atomic.Int64
	target := []Target{{
		ID:     "us",
		Region: "us-east-1",
		Replicate: func(context.Context) error {
			calls.Add(1)
			return nil
		},
	}}

	const objects = 32
	var wg sync.WaitGroup
	for i := 0; i < objects; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			result := coordinator.Replicate(context.Background(), "bucket/object/"+string(rune('a'+i)), target)
			if !result.OK() {
				t.Errorf("object %d result = %+v", i, result)
			}
		}(i)
	}
	wg.Wait()
	if got := calls.Load(); got != objects {
		t.Fatalf("replication calls = %d, want %d", got, objects)
	}
}

func TestCoordinatorWeekLongCompliance(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	monitor := newMonitor(7*24*time.Hour, func() time.Time { return now })
	coordinator := NewCoordinator(testPolicy(t, time.Second), monitor)

	var deniedCalls atomic.Int64
	targets := []Target{
		{
			ID:     "denied",
			Region: "ap-south-1",
			Replicate: func(context.Context) error {
				deniedCalls.Add(1)
				return nil
			},
		},
		{
			ID:     "allowed",
			Region: "us-east-1",
			Replicate: func(context.Context) error {
				return nil
			},
			Verify: func(context.Context) (string, error) {
				return "us-east-1", nil
			},
		},
	}

	const objects = 128
	var wg sync.WaitGroup
	for i := 0; i < objects; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			result := coordinator.Replicate(context.Background(), fmt.Sprintf("bucket/object/%03d", i), targets)
			if !result.OK() {
				t.Errorf("object %d result = %+v", i, result)
			}
		}(i)
	}
	wg.Wait()

	if got := deniedCalls.Load(); got != 0 {
		t.Fatalf("denied target was invoked %d times", got)
	}
	now = now.Add(7 * 24 * time.Hour)
	status := monitor.Status()
	if !status.CompliantForWindow || status.Violations != 0 {
		t.Fatalf("one-week status = %+v", status)
	}
}
