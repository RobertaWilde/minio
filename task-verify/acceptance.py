#!/usr/bin/env python3
"""Black-box acceptance for MinIO presigned-URL expiry / replay protection.

Uses only the Python standard library and SigV4 query/header signing so it can
run against a stock MinIO binary without installing boto3/minio-py.

Scenarios (all required replays must be rejected, normal access must work):
  1. normal presigned GET            -> 200 + exact content
  2. presigned URL used after expiry -> 403
  3. identical presigned URL reused  -> first 200, second 403 (replay)
  4. presigned URL with tampered param/signature -> 403

Environment:
  MINIO_ENDPOINT        default http://127.0.0.1:9000
  MINIO_ROOT_USER       default minioadmin
  MINIO_ROOT_PASSWORD   default minioadmin
  MINIO_REGION          default us-east-1
  MINIO_BUCKET          default presign-replay-accept
  EXPECT_REUSE_ALLOWED  set to "1" when the server runs with replay
                        protection disabled (kill-switch compatibility check)
"""

import datetime as dt
import hashlib
import hmac
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import base64

ENDPOINT = os.environ.get("MINIO_ENDPOINT", "http://127.0.0.1:9000").rstrip("/")
ACCESS_KEY = os.environ.get("MINIO_ROOT_USER", "minioadmin")
SECRET_KEY = os.environ.get("MINIO_ROOT_PASSWORD", "minioadmin")
REGION = os.environ.get("MINIO_REGION", "us-east-1")
BUCKET = os.environ.get("MINIO_BUCKET", "presign-replay-accept")
OBJECT = "hello.txt"
CONTENT = b"hello presigned replay protection\n"
EXPECT_REUSE_ALLOWED = os.environ.get("EXPECT_REUSE_ALLOWED", "0") == "1"

SERVICE = "s3"
ALGORITHM = "AWS4-HMAC-SHA256"
AWS4_REQUEST = "aws4_request"


def aws_uri_encode(value: str) -> str:
    """RFC 3986 encode used by SigV4 canonical query/URI."""
    return urllib.parse.quote(str(value), safe="-_.~")


def sign_key(secret: str, date_stamp: str, region: str, service: str) -> bytes:
    key = hmac.new(("AWS4" + secret).encode(), date_stamp.encode(), hashlib.sha256).digest()
    key = hmac.new(key, region.encode(), hashlib.sha256).digest()
    key = hmac.new(key, service.encode(), hashlib.sha256).digest()
    return hmac.new(key, AWS4_REQUEST.encode(), hashlib.sha256).digest()


def canonical_query_string(params: dict) -> str:
    pairs = [(aws_uri_encode(k), aws_uri_encode(v)) for k, v in params.items()]
    pairs.sort(key=lambda kv: (kv[0], kv[1]))
    return "&".join(f"{k}={v}" for k, v in pairs)


def presign_url(method: str, path: str, expires: int,
                extra_params: dict | None = None,
                now: dt.datetime | None = None) -> str:
    """Build a SigV4 query-string presigned URL for the given method/path."""
    now = now or dt.datetime.now(dt.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = amz_date[:8]
    host = urllib.parse.urlsplit(ENDPOINT).netloc
    encoded_path = urllib.parse.quote(path, safe="/-_.~")

    params = {
        "X-Amz-Algorithm": ALGORITHM,
        "X-Amz-Credential": f"{ACCESS_KEY}/{date_stamp}/{REGION}/{SERVICE}/{AWS4_REQUEST}",
        "X-Amz-Date": amz_date,
        "X-Amz-Expires": str(expires),
        "X-Amz-SignedHeaders": "host",
    }
    if extra_params:
        params.update(extra_params)

    canonical_qs = canonical_query_string(params)
    canonical_headers = f"host:{host}\n"
    signed_headers = "host"
    canonical_request = "\n".join([
        method,
        encoded_path,
        canonical_qs,
        canonical_headers,
        signed_headers,
        "UNSIGNED-PAYLOAD",
    ])

    scope = f"{date_stamp}/{REGION}/{SERVICE}/{AWS4_REQUEST}"
    string_to_sign = "\n".join([
        ALGORITHM,
        amz_date,
        scope,
        hashlib.sha256(canonical_request.encode()).hexdigest(),
    ])
    signature = hmac.new(sign_key(SECRET_KEY, date_stamp, REGION, SERVICE),
                         string_to_sign.encode(), hashlib.sha256).hexdigest()

    params["X-Amz-Signature"] = signature
    query = canonical_query_string(params)
    return f"{ENDPOINT}{encoded_path}?{query}"


def presign_get_url(bucket: str, obj: str, expires: int,
                    extra_params: dict | None = None) -> str:
    return presign_url("GET", f"/{bucket}/{obj}", expires, extra_params=extra_params)


def presign_v2_get_url(bucket: str, obj: str, expires_unix: int) -> str:
    """Build an AWS Signature V2 query-string presigned GET URL."""
    resource = f"/{bucket}/{obj}"
    string_to_sign = f"GET\n\n\n{expires_unix}\n{resource}"
    digest = hmac.new(SECRET_KEY.encode(), string_to_sign.encode(), hashlib.sha1).digest()
    signature = base64.b64encode(digest).decode()
    query = urllib.parse.urlencode({
        "AWSAccessKeyId": ACCESS_KEY,
        "Expires": str(expires_unix),
        "Signature": signature,
    })
    return f"{ENDPOINT}{resource}?{query}"


def signed_request(method: str, path: str, body: bytes = b"",
                   extra_headers: dict | None = None) -> urllib.request.Request:
    """Build a header-SigV4-signed request for setup (create bucket / put)."""
    now = dt.datetime.now(dt.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = amz_date[:8]
    host = urllib.parse.urlsplit(ENDPOINT).netloc
    payload_hash = hashlib.sha256(body).hexdigest()

    headers = {
        "Host": host,
        "X-Amz-Date": amz_date,
        "X-Amz-Content-Sha256": payload_hash,
    }
    if extra_headers:
        headers.update(extra_headers)

    signed_names = sorted(h.lower() for h in headers)
    canonical_headers = "".join(
        f"{name}:{str(headers.get(_orig(headers, name))).strip()}\n"
        for name in signed_names
    )
    signed_headers = ";".join(signed_names)
    canonical_request = "\n".join([
        method,
        aws_uri_encode(path),
        "",
        canonical_headers,
        signed_headers,
        payload_hash,
    ])
    scope = f"{date_stamp}/{REGION}/{SERVICE}/{AWS4_REQUEST}"
    string_to_sign = "\n".join([
        ALGORITHM,
        amz_date,
        scope,
        hashlib.sha256(canonical_request.encode()).hexdigest(),
    ])
    signature = hmac.new(sign_key(SECRET_KEY, date_stamp, REGION, SERVICE),
                         string_to_sign.encode(), hashlib.sha256).hexdigest()
    headers["Authorization"] = (
        f"{ALGORITHM} Credential={ACCESS_KEY}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return urllib.request.Request(ENDPOINT + path, data=body if body else None,
                                  headers=headers, method=method)


def _orig(headers: dict, lower_name: str) -> str:
    for key in headers:
        if key.lower() == lower_name:
            return key
    return lower_name


def http_call(url: str, method: str = "GET", body: bytes | None = None,
              headers: dict | None = None):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    if isinstance(url, urllib.request.Request):
        req = url
    else:
        req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with opener.open(req, timeout=20) as resp:
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), dict(exc.headers or {})
    except Exception as exc:  # network / connection errors
        return 0, str(exc).encode(), {}


def error_info(body: bytes) -> tuple[str, str]:
    try:
        root = ET.fromstring(body)
        code = root.findtext("Code") or ""
        message = root.findtext("Message") or ""
        return code, message
    except Exception:
        return "", body.decode("utf-8", "replace")[:300]


results = []


def check(name: str, ok: bool, detail: str = ""):
    results.append((name, ok, detail))
    mark = "PASS" if ok else "FAIL"
    print(f"[{mark}] {name}" + (f" -- {detail}" if detail else ""))


def wait_for_server(timeout: int = 60) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        status, _, _ = http_call(ENDPOINT + "/minio/health/live")
        if status in (200, 403):
            return True
        time.sleep(1)
    return False


def setup():
    bucket_url = presign_url("PUT", f"/{BUCKET}", expires=300)
    status, body, _ = http_call(bucket_url, method="PUT", body=b"")
    if status not in (200, 409):
        raise RuntimeError(f"create bucket failed: {status} {body[:200]!r}")
    object_url = presign_url("PUT", f"/{BUCKET}/{OBJECT}", expires=300)
    status, body, _ = http_call(object_url, method="PUT", body=CONTENT,
                                headers={"Content-Type": "text/plain"})
    if status != 200:
        raise RuntimeError(f"put object failed: {status} {body[:200]!r}")


def scenario_normal():
    url = presign_get_url(BUCKET, OBJECT, expires=300)
    status, body, _ = http_call(url)
    check("normal presigned GET returns 200 and exact content",
          status == 200 and body == CONTENT, f"status={status} bytes={len(body)}")

    # Two distinct presigned URLs (extra signed param) must each work once.
    url_a = presign_get_url(BUCKET, OBJECT, 300, extra_params={"x-test-nonce": "aaa"})
    url_b = presign_get_url(BUCKET, OBJECT, 300, extra_params={"x-test-nonce": "bbb"})
    sa, ba, _ = http_call(url_a)
    sb, bb, _ = http_call(url_b)
    check("distinct presigned URLs are not over-blocked",
          sa == 200 and ba == CONTENT and sb == 200 and bb == CONTENT,
          f"a={sa} b={sb}")


def scenario_expired():
    url = presign_get_url(BUCKET, OBJECT, expires=1)
    time.sleep(3.0)  # X-Amz-Date has 1s resolution; make expiry unambiguous
    status, body, _ = http_call(url)
    code, message = error_info(body)
    rejected = status == 403 and ("expired" in message.lower() or code == "AccessDenied")
    check("expired presigned URL is rejected (403)",
          rejected, f"status={status} code={code} message={message!r}")


def scenario_reuse():
    url = presign_get_url(BUCKET, OBJECT, expires=300)
    first, body1, _ = http_call(url)
    if EXPECT_REUSE_ALLOWED:
        second, body2, _ = http_call(url)
        check("kill-switch off: reuse remains allowed (compat)",
              first == 200 and body1 == CONTENT and second == 200 and body2 == CONTENT,
              f"first={first} second={second}")
        return
    if first != 200 or body1 != CONTENT:
        check("reuse scenario: first use succeeds", False,
              f"first status={first} body={body1[:80]!r}")
        return
    check("reuse scenario: first use succeeds", True, f"status={first}")

    second, body2, _ = http_call(url)
    code, message = error_info(body2)
    replay_signaled = "replay" in message.lower() or "already been used" in message.lower()
    rejected = second == 403 and replay_signaled
    check("repeated use of same presigned URL is rejected (403 + replay hint)",
          rejected, f"second status={second} code={code} message={message!r}")


def scenario_tamper():
    url = presign_get_url(BUCKET, OBJECT, expires=300)
    match = re.search(r"(X-Amz-Signature=)([0-9a-f]{64})", url)
    assert match, "presigned URL must contain X-Amz-Signature"
    sig = match.group(2)
    flipped = ("0" if sig[-1] != "0" else "1") + sig[1:]
    tampered_sig_url = url[:match.start(2)] + flipped + url[match.end(2):]
    status, body, _ = http_call(tampered_sig_url)
    code, message = error_info(body)
    check("tampered X-Amz-Signature is rejected (403)",
          status == 403, f"status={status} code={code} message={message!r}")

    tampered_expires_url = url.replace("X-Amz-Expires=300", "X-Amz-Expires=299", 1)
    if tampered_expires_url != url:
        status, body, _ = http_call(tampered_expires_url)
        code, message = error_info(body)
        check("tampered X-Amz-Expires parameter is rejected (403)",
              status == 403, f"status={status} code={code} message={message!r}")
    else:
        check("tampered X-Amz-Expires parameter is rejected (403)", False,
              "could not locate X-Amz-Expires=300 in URL")


def scenario_v2():
    future = int(time.time()) + 300
    url = presign_v2_get_url(BUCKET, OBJECT, future)
    first, body, _ = http_call(url)
    check("V2 presigned GET first use returns 200",
          first == 200 and body == CONTENT, f"status={first} body={body[:80]!r}")
    second, body2, _ = http_call(url)
    code, message = error_info(body2)
    check("V2 identical reuse is rejected (403 replay)",
          second == 403 and "replay" in message.lower(),
          f"second status={second} code={code} message={message!r}")

    expired_url = presign_v2_get_url(BUCKET, OBJECT, int(time.time()) - 10)
    status, body, _ = http_call(expired_url)
    code, message = error_info(body)
    check("V2 expired presigned URL is rejected (403)",
          status == 403 and "expired" in message.lower(),
          f"status={status} code={code} message={message!r}")


def main():
    print(f"target={ENDPOINT} bucket={BUCKET} region={REGION} "
          f"expect_reuse_allowed={EXPECT_REUSE_ALLOWED}")
    if not wait_for_server():
        print("server did not become ready", file=sys.stderr)
        return 2
    setup()
    scenario_normal()
    scenario_expired()
    scenario_reuse()
    scenario_tamper()
    scenario_v2()

    failed = [name for name, ok, _ in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    if failed:
        print("FAILED:")
        for name in failed:
            print(f"  - {name}")
        return 1
    print("ALL ACCEPTANCE CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
