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

package cmd

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio/internal/logger"
	"github.com/minio/minio/internal/residency"
)

const (
	envReplicationResidencyAllowedRegions   = "MINIO_REPLICATION_RESIDENCY_ALLOWED_REGIONS"
	envReplicationResidencyDeniedRegions    = "MINIO_REPLICATION_RESIDENCY_DENIED_REGIONS"
	envReplicationResidencyAllowUnknown     = "MINIO_REPLICATION_RESIDENCY_ALLOW_UNKNOWN"
	envReplicationResidencyMaxLatency       = "MINIO_REPLICATION_RESIDENCY_MAX_LATENCY"
	envReplicationResidencyComplianceWindow = "MINIO_REPLICATION_RESIDENCY_COMPLIANCE_WINDOW"
)

var (
	globalReplicationResidencyPolicy  atomic.Pointer[residency.Policy]
	globalReplicationResidencyMonitor atomic.Pointer[residency.Monitor]
	replicationResidencyLoadOnce      sync.Once
)

func residencyPolicy() *residency.Policy {
	if policy := globalReplicationResidencyPolicy.Load(); policy != nil {
		return policy
	}
	replicationResidencyLoadOnce.Do(loadReplicationResidencyPolicy)
	return globalReplicationResidencyPolicy.Load()
}

func residencyMonitor() *residency.Monitor {
	if monitor := globalReplicationResidencyMonitor.Load(); monitor != nil {
		return monitor
	}
	replicationResidencyLoadOnce.Do(loadReplicationResidencyPolicy)
	return globalReplicationResidencyMonitor.Load()
}

func loadReplicationResidencyPolicy() {
	cfg := residency.Config{
		AllowedRegions: splitRegionList(os.Getenv(envReplicationResidencyAllowedRegions)),
		DeniedRegions:  splitRegionList(os.Getenv(envReplicationResidencyDeniedRegions)),
	}
	if value := strings.TrimSpace(os.Getenv(envReplicationResidencyAllowUnknown)); value != "" {
		allowUnknown, err := strconv.ParseBool(value)
		if err != nil {
			installResidencyFailure(fmt.Errorf("invalid %s: %w", envReplicationResidencyAllowUnknown, err))
			return
		}
		cfg.AllowUnknown = allowUnknown
	}
	if value := strings.TrimSpace(os.Getenv(envReplicationResidencyMaxLatency)); value != "" {
		maxLatency, err := time.ParseDuration(value)
		if err != nil {
			installResidencyFailure(fmt.Errorf("invalid %s: %w", envReplicationResidencyMaxLatency, err))
			return
		}
		cfg.MaxLatency = maxLatency
	}
	if value := strings.TrimSpace(os.Getenv(envReplicationResidencyComplianceWindow)); value != "" {
		window, err := time.ParseDuration(value)
		if err != nil {
			installResidencyFailure(fmt.Errorf("invalid %s: %w", envReplicationResidencyComplianceWindow, err))
			return
		}
		cfg.ComplianceWindow = window
	}

	policy, err := residency.NewPolicy(cfg)
	if err != nil {
		installResidencyFailure(err)
		return
	}
	globalReplicationResidencyPolicy.Store(policy)
	globalReplicationResidencyMonitor.Store(residency.NewMonitor(policy.ComplianceWindow()))
}

func installResidencyFailure(err error) {
	logger.Error("Unable to initialize replication residency policy: %v", err)
	policy, policyErr := residency.NewPolicy(residency.Config{
		AllowedRegions: []string{"__invalid_residency_configuration__"},
	})
	if policyErr != nil {
		panic(policyErr)
	}
	globalReplicationResidencyPolicy.Store(policy)
	globalReplicationResidencyMonitor.Store(residency.NewMonitor(residency.DefaultComplianceWindow))
}

func splitRegionList(value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	fields := strings.FieldsFunc(value, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\t' || r == ' '
	})
	return fields
}

func isResidencyViolation(err error) bool {
	return errors.Is(err, residency.ErrRegionNotAllowed) || errors.Is(err, residency.ErrUnknownRegion)
}

func validateResidencyRegion(region string) error {
	policy := residencyPolicy()
	if policy == nil || !policy.Enabled() {
		return nil
	}
	return policy.Permit(region)
}

func residencyRegionForTarget(bucket, arn string) string {
	if parsed, err := madmin.ParseARN(arn); err == nil && parsed.Region != "" {
		return parsed.Region
	}
	if globalBucketTargetSys != nil {
		if target := globalBucketTargetSys.GetRemoteTargetClient(bucket, arn); target != nil && target.Region != "" {
			return target.Region
		}
	}
	return ""
}

func filterResidencyTargetARNs(bucket string, arns []string) []string {
	policy := residencyPolicy()
	if policy == nil || !policy.Enabled() {
		return arns
	}

	allowed := make([]string, 0, len(arns))
	for _, arn := range arns {
		region := residencyRegionForTarget(bucket, arn)
		if err := policy.Permit(region); err != nil {
			replLogOnceIf(GlobalContext, fmt.Errorf("residency policy blocked replication target %s in region %q: %w", arn, region, err), "residency-target-"+arn)
			residencyMonitor().RecordBlockedPlacement()
			continue
		}
		allowed = append(allowed, arn)
	}
	return allowed
}

func residencyTargetAllowed(bucket, arn string) bool {
	policy := residencyPolicy()
	if policy == nil || !policy.Enabled() {
		return true
	}
	return policy.Allowed(residencyRegionForTarget(bucket, arn))
}

func errNoResidencyTarget(bucket, object string) error {
	return fmt.Errorf("no residency-compliant replication target for %s/%s", bucket, object)
}
