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
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/minio/minio/internal/config"
	xhttp "github.com/minio/minio/internal/http"
	"github.com/minio/minio/internal/residency"
)

func installTestResidencyPolicy(t *testing.T, cfg residency.Config) (*residency.Policy, *residency.Monitor) {
	t.Helper()
	policy, err := residency.NewPolicy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	monitor := residency.NewMonitor(policy.ComplianceWindow())

	oldPolicy := globalReplicationResidencyPolicy.Load()
	oldMonitor := globalReplicationResidencyMonitor.Load()
	globalReplicationResidencyPolicy.Store(policy)
	globalReplicationResidencyMonitor.Store(monitor)
	t.Cleanup(func() {
		globalReplicationResidencyPolicy.Store(oldPolicy)
		globalReplicationResidencyMonitor.Store(oldMonitor)
	})
	return policy, monitor
}

func setTestSiteRegion(t *testing.T, region string) {
	t.Helper()
	old := globalSite.Region()
	if err := os.Setenv(config.EnvSiteRegion, region); err != nil {
		t.Fatal(err)
	}
	site, err := config.LookupSite(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	globalSite.Update(site)
	t.Cleanup(func() {
		if old == "" {
			_ = os.Unsetenv(config.EnvSiteRegion)
		} else {
			_ = os.Setenv(config.EnvSiteRegion, old)
		}
		site, err := config.LookupSite(nil, nil)
		if err == nil {
			globalSite.Update(site)
		}
	})
}

func TestFilterResidencyTargetARNs(t *testing.T) {
	_, monitor := installTestResidencyPolicy(t, residency.Config{
		AllowedRegions: []string{"us-east-1"},
	})

	allowed := "arn:minio:replication:us-east-1:deployment:allowed"
	denied := "arn:minio:replication:eu-west-1:deployment:denied"
	got := filterResidencyTargetARNs("bucket", []string{allowed, denied})
	if len(got) != 1 || got[0] != allowed {
		t.Fatalf("filtered targets = %v, want only %s", got, allowed)
	}
	if monitor.Status().BlockedPlacements != 1 {
		t.Fatalf("blocked placements = %d, want 1", monitor.Status().BlockedPlacements)
	}
}

func TestReplicationResidencyMiddleware(t *testing.T) {
	installTestResidencyPolicy(t, residency.Config{
		AllowedRegions: []string{"us-east-1"},
	})
	setTestSiteRegion(t, "us-east-1")

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get(xhttp.MinIOTargetResidencyRegion); got != "" {
			t.Errorf("residency declaration leaked into application handler: %q", got)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	handler := setReplicationResidencyMiddleware(next)

	t.Run("matching permitted region", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPut, "/bucket/object", nil)
		req.Header.Set(xhttp.MinIOTargetResidencyRegion, "US-EAST-1")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
		}
	})

	t.Run("mislabelled target", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPut, "/bucket/object", nil)
		req.Header.Set(xhttp.MinIOTargetResidencyRegion, "eu-west-1")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
		}
	})

	t.Run("actual region not permitted", func(t *testing.T) {
		setTestSiteRegion(t, "ap-south-1")
		req := httptest.NewRequest(http.MethodPut, "/bucket/object", nil)
		req.Header.Set(xhttp.MinIOTargetResidencyRegion, "ap-south-1")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
		}
	})

	t.Run("legacy replication request in denied region", func(t *testing.T) {
		setTestSiteRegion(t, "ap-south-1")
		req := httptest.NewRequest(http.MethodPut, "/bucket/object", nil)
		req.Header.Set(xhttp.MinIOSourceReplicationRequest, "true")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
		}
	})

	t.Run("legacy replication request in permitted region", func(t *testing.T) {
		setTestSiteRegion(t, "us-east-1")
		req := httptest.NewRequest(http.MethodPut, "/bucket/object", nil)
		req.Header.Set(xhttp.MinIOSourceReplicationRequest, "true")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
		}
	})
}
