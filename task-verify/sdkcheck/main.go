// Command sdkcheck exercises the presigned-URL replay protection with the
// official minio-go SDK (the same signing path used by most acceptance
// harnesses). It is a standalone black-box check against a running MinIO
// server; see ../README.md.
package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

const content = "sdk presigned replay check\n"

func main() {
	endpoint := getenv("MINIO_ENDPOINT", "127.0.0.1:19006")
	accessKey := getenv("MINIO_ROOT_USER", "minioadmin")
	secretKey := getenv("MINIO_ROOT_PASSWORD", "minioadmin")
	region := getenv("MINIO_REGION", "us-east-1")
	bucket := getenv("MINIO_BUCKET", "sdk-replay-accept")
	object := "sdk-hello.txt"

	cli, err := minio.New(endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(accessKey, secretKey, ""),
		Secure: false,
		Region: region,
	})
	if err != nil {
		fatal("create client: %v", err)
	}

	ctx := context.Background()
	if err := cli.MakeBucket(ctx, bucket, minio.MakeBucketOptions{Region: region}); err != nil {
		if !strings.Contains(err.Error(), "Your previous request to create the named bucket succeeded") &&
			!strings.Contains(err.Error(), "BucketAlreadyOwnedByYou") {
			fatal("make bucket: %v", err)
		}
	}
	if _, err := cli.PutObject(ctx, bucket, object, strings.NewReader(content), int64(len(content)),
		minio.PutObjectOptions{ContentType: "text/plain"}); err != nil {
		fatal("put object: %v", err)
	}

	failures := 0
	check := func(name string, ok bool, detail string) {
		if ok {
			fmt.Printf("[PASS] %s -- %s\n", name, detail)
		} else {
			failures++
			fmt.Printf("[FAIL] %s -- %s\n", name, detail)
		}
	}

	doGet := func(rawURL string) (int, string) {
		resp, err := http.Get(rawURL)
		if err != nil {
			return 0, err.Error()
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	// 1. Normal SDK presigned GET.
	normalURL, err := cli.PresignedGetObject(ctx, bucket, object, 300*time.Second, nil)
	if err != nil {
		fatal("presign normal: %v", err)
	}
	status, body := doGet(normalURL.String())
	check("SDK normal presigned GET 200 + content", status == http.StatusOK && body == content,
		fmt.Sprintf("status=%d", status))

	// 2. Expired after short TTL.
	expiredURL, err := cli.PresignedGetObject(ctx, bucket, object, 2*time.Second, nil)
	if err != nil {
		fatal("presign expired: %v", err)
	}
	time.Sleep(3500 * time.Millisecond)
	status, body = doGet(expiredURL.String())
	check("SDK expired presigned URL rejected 403", status == http.StatusForbidden && strings.Contains(body, "Request has expired"),
		fmt.Sprintf("status=%d body=%s", status, truncate(body, 160)))

	// 3. Repeated use of the same long-lived URL.
	reuseURL, err := cli.PresignedGetObject(ctx, bucket, object, 300*time.Second, nil)
	if err != nil {
		fatal("presign reuse: %v", err)
	}
	firstStatus, firstBody := doGet(reuseURL.String())
	secondStatus, secondBody := doGet(reuseURL.String())
	check("SDK reuse first use 200", firstStatus == http.StatusOK && firstBody == content,
		fmt.Sprintf("status=%d", firstStatus))
	check("SDK identical reuse rejected 403 replay",
		secondStatus == http.StatusForbidden && strings.Contains(secondBody, "replay"),
		fmt.Sprintf("status=%d body=%s", secondStatus, truncate(secondBody, 200)))

	// 4. Tampered signature parameter.
	tamperURL, err := cli.PresignedGetObject(ctx, bucket, object, 300*time.Second, nil)
	if err != nil {
		fatal("presign tamper: %v", err)
	}
	raw := tamperURL.String()
	idx := strings.LastIndex(raw, "X-Amz-Signature=")
	if idx < 0 {
		fatal("signature param not found in %s", raw)
	}
	sigStart := idx + len("X-Amz-Signature=")
	sig := raw[sigStart:]
	flipped := "0"
	if strings.HasPrefix(sig, "0") {
		flipped = "1"
	}
	tampered := raw[:sigStart] + flipped + sig[1:]
	status, body = doGet(tampered)
	check("SDK tampered signature rejected 403", status == http.StatusForbidden,
		fmt.Sprintf("status=%d body=%s", status, truncate(body, 160)))

	if failures > 0 {
		fmt.Printf("\n%d SDK acceptance check(s) FAILED\n", failures)
		os.Exit(1)
	}
	fmt.Println("\nALL SDK ACCEPTANCE CHECKS PASSED")
}

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func truncate(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(2)
}
