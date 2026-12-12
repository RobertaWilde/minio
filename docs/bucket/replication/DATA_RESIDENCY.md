# Data Residency for Bucket Replication

MinIO bucket replication can copy object data to a target in another region.
When a residency boundary applies, a target configured with a disallowed region
must never receive bytes, even if it was added before the policy was enabled.

The residency boundary is opt-in. With no residency environment variables set,
replication behavior is unchanged.

## Configuration

Set the following variables on every source cluster before starting MinIO:

| Variable | Description |
| --- | --- |
| `MINIO_REPLICATION_RESIDENCY_ALLOWED_REGIONS` | Comma, semicolon, or whitespace separated allow-list. When set, only these regions are permitted. |
| `MINIO_REPLICATION_RESIDENCY_DENIED_REGIONS` | Regions that are always denied. Deny wins over allow. |
| `MINIO_REPLICATION_RESIDENCY_ALLOW_UNKNOWN` | Permit targets whose region cannot be determined. Defaults to `false`; unknown placement is denied. |
| `MINIO_REPLICATION_RESIDENCY_MAX_LATENCY` | Replication latency budget. Defaults to `5s`; values above `5s` are clamped to `5s`. |
| `MINIO_REPLICATION_RESIDENCY_COMPLIANCE_WINDOW` | Sliding audit window. Defaults to `168h` (one week). |

The target region is the region recorded in the replication target
(`mc replicate add ... --region <region>`), which is also embedded in the
target ARN.

Example:

```sh
export MINIO_REPLICATION_RESIDENCY_ALLOWED_REGIONS=us-east-1,eu-central-1
export MINIO_REPLICATION_RESIDENCY_DENIED_REGIONS=ap-south-1
export MINIO_REPLICATION_RESIDENCY_MAX_LATENCY=5s
export MINIO_REPLICATION_RESIDENCY_COMPLIANCE_WINDOW=168h
minio server /data
```

The **target** server must also expose its real location with
`MINIO_SITE_REGION` (and should run with the same residency policy). Without a
real target region the destination cannot prove where the bytes landed and the
write is rejected.

## Enforcement Layers

1. **Target configuration**: adding or updating a replication target in a
   disallowed or unknown region fails with
   `XMinioReplicationResidencyViolation`.
2. **Replication decision**: targets outside the boundary are removed before a
   replication decision is persisted or queued. Existing non-compliant target
   configurations are therefore harmless.
3. **Target write binding**: the source declares the expected target region on
   every replicated PUT, multipart upload, and metadata copy. The destination
   compares that declaration with its actual `MINIO_SITE_REGION` and with its
   own residency policy. A mismatch is rejected before the object is written.

The destination check is important because a stale or incorrect target label
must not be able to turn into an actual out-of-region copy.

## Latency and Failure Behavior

Synchronous replication is bounded by the residency latency budget. If the
target cannot complete within the budget, the source request remains available
and the operation is retried through the normal replication queue. Asynchronous
replication remains non-blocking for the source request.

Per-target failures do not stop compliant targets. The replication result is
degraded, while successful copies in permitted regions complete normally. A
failed region does not cause the source write to be re-routed to a denied
region.

## Concurrency

Object replication continues to use MinIO's per-object namespace lock.
Residency decisions, target filtering, blocked-placement counters, and the
sliding audit window are safe for concurrent access. The reusable coordinator
in `internal/residency` additionally coalesces concurrent requests for the same
object version so duplicate workers cannot race to create the same replica.

## Compliance Audit

`internal/residency.Monitor` maintains a bounded sliding window of actual
violations. Prevented placements are counted separately as blocked attempts and
are not treated as violations.

`Status.CompliantForWindow` becomes true only after the full configured window
has elapsed without an object being observed in a denied region. The default
window is one week, so a clean status directly supports a continuous
seven-day compliance check.

Coordinate a replicated object through `residency.Coordinator` when a caller
needs both placement policy and post-write verification. A target can provide a
`Verify` function that returns the region where the object actually landed. A
mismatch is recorded as a violation and the replication result is failed.

## Verification

Run the focused checks:

```sh
go test ./internal/residency
go test -race ./internal/residency
go test ./cmd -run 'Residency'
```

The tests cover:

- denied targets are never invoked;
- a failed region degrades to another permitted target;
- a slow target is cut off at the configured budget;
- concurrent requests for one object version perform one copy;
- a post-write region mismatch is recorded as a violation;
- a simulated seven-day clean window reports continuous compliance.

## Site Replication Note

Site replication peer metadata does not currently carry a region. When a
residency policy is enabled, targets with an unknown region are denied unless
`MINIO_REPLICATION_RESIDENCY_ALLOW_UNKNOWN=true` is explicitly set. Prefer
bucket replication targets with an explicit `--region` for strict residency
enforcement.
