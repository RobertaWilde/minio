# Presigned URL replay-protection acceptance harness

`acceptance.py` is a dependency-free (Python 3 standard library) black-box
acceptance script for the presigned URL expiry / replay protection added in
`cmd/presign-replay.go` and `internal/presign/`. It signs requests with
SigV4 (and SigV2 for the legacy query format) itself.

It verifies:

- a fresh presigned GET returns `200` with the exact object content;
- two distinct presigned URLs each work once (no over-blocking);
- a presigned URL used after its short expiry returns `403` (`Request has expired`);
- the first use of a long-lived presigned URL succeeds and the identical
  second use returns `403` with a replay message;
- tampering with `X-Amz-Signature` or `X-Amz-Expires` returns `403`
  (`SignatureDoesNotMatch`);
- the same reuse/expiry behavior for SigV2 presigned URLs.

## Run

```sh
# 1. Build MinIO from this tree
go build -o /tmp/minio .

# 2. Start a server (default protection enabled)
mkdir -p /tmp/minio-data
MINIO_ROOT_USER=minioadmin MINIO_ROOT_PASSWORD=minioadmin \
  /tmp/minio server /tmp/minio-data --address 127.0.0.1:19000

# 3. Run the checks
MINIO_ENDPOINT=http://127.0.0.1:19000 python3 task-verify/acceptance.py
```

Override `MINIO_ENDPOINT`, `MINIO_ROOT_USER`, `MINIO_ROOT_PASSWORD`,
`MINIO_REGION` and `MINIO_BUCKET` as needed.

## Kill-switch / compatibility check

Start a second server with `MINIO_API_PRESIGN_REPLAY_PROTECTION=off` and run:

```sh
MINIO_ENDPOINT=http://127.0.0.1:19001 EXPECT_REUSE_ALLOWED=1 \
  MINIO_BUCKET=presign-replay-off python3 task-verify/acceptance.py
```

In that mode identical-URL reuse is allowed again (upstream behavior), while
expiry and signature tampering remain rejected.
