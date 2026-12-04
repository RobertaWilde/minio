# Presigned URL Expiry and Replay Protection

MinIO validates AWS Signature Version 4 (and Version 2) query-string
presigned URLs on every request:

- The signature binds the HTTP method, URI, signed headers and every query
  parameter, so changing any parameter (including `X-Amz-Expires`,
  `X-Amz-Date`, the credential or the signature) invalidates the request with
  `SignatureDoesNotMatch` (`403`).
- The URL expiry (`X-Amz-Date` + `X-Amz-Expires`, or the V2 `Expires` Unix
  timestamp) is enforced; expired URLs are rejected with
  `AccessDenied` / `Request has expired` (`403`).

In addition, MinIO now detects replay of a valid presigned URL. A
fingerprint of the canonicalized signed request (method, path and sorted
query string, SHA-256) is recorded in a bounded, time-to-live cache the
first time the URL is authenticated. A second, byte-for-byte (or
parameter-order-equivalent) use of the same URL while it is still valid is
rejected with `AccessDenied` and the message
`Presigned URL replay detected ...` (`403`). In effect, presigned URLs are
single-use by default, which is the recommended setting for distributing
time-limited access to clients.

The check is performed at the shared authentication entry point used by all
S3 APIs and is idempotent for the repeated authentication calls a single
HTTP request may trigger (for example object-lock permission probes or
CopyObject checking source and destination). It does not affect requests
authenticated with an `Authorization` header, anonymous requests, or
presigned URLs that are used exactly once.

## Configuration

| Environment variable | Default | Description |
| --- | --- | --- |
| `MINIO_API_PRESIGN_REPLAY_PROTECTION` | `on` | Set to `off` to disable replay/one-time enforcement and restore the upstream behavior where a presigned URL may be reused until its expiry. Expiry and signature validation remain active regardless. |
| `MINIO_API_PRESIGN_REPLAY_MAX_ENTRIES` | `100000` | Maximum number of URL fingerprints kept in the in-memory cache. Expired entries are evicted lazily; when the cap is reached the oldest entries are removed first. |

The replay cache is local to each MinIO process and entries live no longer
than the corresponding presigned URL's expiry. In a distributed deployment a
replay delivered to a different node is not tracked by this cache; single
node and load-balanced deployments that pin a client to one node are fully
covered.

## Verification

The repository includes a standard-library-only black-box acceptance script
under `task-verify/acceptance.py`. It starts from a running MinIO server and
checks normal presigned access plus the three required replay cases
(after expiry, identical reuse, and tampered parameters), for both SigV4
and SigV2 presigned URLs:

```sh
go build -o /tmp/minio .
MINIO_ROOT_USER=minioadmin MINIO_ROOT_PASSWORD=minioadmin \
  /tmp/minio server /tmp/minio-data --address 127.0.0.1:9000

MINIO_ENDPOINT=http://127.0.0.1:9000 python3 task-verify/acceptance.py
```

Unit tests for the cache and the request wiring live in
`internal/presign/replay_test.go` and `cmd/presign-replay_test.go`.
