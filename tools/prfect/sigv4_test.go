package main

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

func awsCred(t *testing.T, extra string) *credential {
	t.Helper()
	c, err := parseCredential(3, SealMeta{Name: "aws", Kind: credentialKind},
		[]byte(`{"v":1,"sign":"aws-sigv4","secret":"wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY","aws_access_key_id":"AKIDEXAMPLE","hosts":["*.amazonaws.com"]`+extra+`}`))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// AWS's own test suite (aws-sig-v4-test-suite, get-vanilla): the signature
// prfect makes with the real key must be AWS's.
func TestResignAWSMatchesAWSTestSuite(t *testing.T) {
	c := awsCred(t, "")
	r, _ := http.NewRequest("GET", "https://example.amazonaws.com/", nil)
	r.Header.Set("X-Amz-Date", "20150830T123600Z")
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+c.placeholder+"/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=00")
	if err := resignAWS(r, c); err != nil {
		t.Fatal(err)
	}
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	if got := r.Header.Get("Authorization"); got != want {
		t.Fatalf("Authorization:\n got %s\nwant %s", got, want)
	}
}

func TestResignAWSRefuses(t *testing.T) {
	c := awsCred(t, "")
	for name, mod := range map[string]func(r *http.Request){
		"another key": func(r *http.Request) {
			r.Header.Set("Authorization", strings.Replace(r.Header.Get("Authorization"), c.placeholder, "AKIAOTHER0000000000", 1))
		},
		"chunk-signed":   func(r *http.Request) { r.Header.Set("X-Amz-Content-Sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD") },
		"presigned":      func(r *http.Request) { r.URL.RawQuery = "X-Amz-Credential=x" },
		"date mismatch":  func(r *http.Request) { r.Header.Set("X-Amz-Date", "20990101T000000Z") },
		"not SigV4 auth": func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+c.placeholder) },
	} {
		r, _ := http.NewRequest("GET", "https://s3.us-east-1.amazonaws.com/b", nil)
		r.Header.Set("X-Amz-Date", "20261219T000000Z")
		r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+c.placeholder+"/20261219/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=00")
		mod(r)
		if err := resignAWS(r, c); err == nil {
			t.Errorf("%s: re-signed anyway", name)
		}
	}
}

func TestAWSBaseHost(t *testing.T) {
	for seg, want := range map[string]string{
		"aws":                 "s3.us-west-2.amazonaws.com",
		"aws=bedrock-runtime": "bedrock-runtime.us-west-2.amazonaws.com",
	} {
		r, _ := http.NewRequest("GET", "http://x/", nil)
		r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=AKIAPRFECT0000000000/20261219/us-west-2/s3/aws4_request, SignedHeaders=host, Signature=0")
		if got, ok, err := awsBaseHost(seg, r); !ok || err != nil || got != want {
			t.Errorf("%s: %q %v %v, want %q", seg, got, ok, err, want)
		}
	}
	r, _ := http.NewRequest("GET", "http://x/", nil)
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=AKIAPRFECT0000000000/20261219/cn-north-1/iam/aws4_request, SignedHeaders=host, Signature=0")
	if got, _, _ := awsBaseHost("aws", r); got != "iam.amazonaws.com.cn" {
		t.Errorf("global service in China: %q", got)
	}
	if _, ok, err := awsBaseHost("aws=evil.com/x", r); !ok || err == nil {
		t.Error("a bad endpoint name went through")
	}
	if _, ok, _ := awsBaseHost("api.github.com", r); ok {
		t.Error("an ordinary host was taken for AWS")
	}
}

func TestAWSEnvHasNoCAAndBlanksTheSessionToken(t *testing.T) {
	c := awsCred(t, "")
	s, err := startRunSession([]*credential{c}, time.Now().Add(time.Minute), false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	env := strings.Join(s.env, "\n")
	for _, want := range []string{"AWS_ACCESS_KEY_ID=" + c.placeholder, "AWS_SESSION_TOKEN=\n", "/aws\n", "AWS_ENDPOINT_URL_BEDROCK_RUNTIME=http://127.0.0.1:"} {
		if !strings.Contains(env+"\n", want) {
			t.Errorf("env lacks %q", want)
		}
	}
	if strings.Contains(env, "SSL_CERT_FILE") || strings.Contains(env, "AWS_CA_BUNDLE") || strings.Contains(env, "wJalr") {
		t.Fatalf("env:\n%s", env)
	}
}

// TestAWSWithBoto3 runs boto3 against prfect's base URL, and has botocore
// check the request the "real" AWS got: signed with the real key, for the
// right host and path. Needs uv (it fetches boto3), so PRFECT_TOOLS_TEST=1.
func TestAWSWithBoto3(t *testing.T) {
	if os.Getenv("PRFECT_TOOLS_TEST") == "" {
		t.Skip("set PRFECT_TOOLS_TEST=1 (fetches boto3 with uv)")
	}
	if _, err := exec.LookPath("uv"); err != nil {
		t.Skip("no uv")
	}
	type seen struct {
		Method, Host, Path, Query string
		Headers                   map[string]string
		Body                      string
	}
	var mu sync.Mutex
	var got []seen
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		h := map[string]string{"host": r.Host}
		for k := range r.Header {
			h[strings.ToLower(k)] = strings.Join(r.Header.Values(k), ",")
		}
		mu.Lock()
		got = append(got, seen{r.Method, r.Host, r.URL.EscapedPath(), r.URL.RawQuery, h, string(b)})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{}`))
	}))
	defer up.Close()
	c := awsCred(t, `,"aws_session_token":"FwoGZXIvYXdzEXAMPLE"`)
	s, err := startRunSession([]*credential{c}, time.Time{}, false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	dial := func(network, addr string) (net.Conn, error) { return net.Dial("tcp", up.Listener.Addr().String()) }
	s.proxy.upstream = &http.Transport{Dial: dial, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}

	client := `
import boto3, json
from botocore.config import Config
cfg = Config(retries={"max_attempts": 1}, region_name="us-west-2")
for call in [lambda: boto3.client("s3", config=cfg).put_object(Bucket="my-bucket", Key="k/x y+z=.txt", Body=b"hi"),
             lambda: boto3.client("s3", config=cfg).list_objects_v2(Bucket="my-bucket", Prefix="a b/c"),
             lambda: boto3.client("sts", config=cfg).get_caller_identity(),
             lambda: boto3.client("bedrock-runtime", config=cfg).invoke_model(modelId="anthropic.claude:0", body=b"{}"),
             lambda: boto3.client("dynamodb", config=cfg).list_tables()]:
    try: call()
    except Exception as e: print("call:", type(e).__name__, e)
`
	cmd := exec.Command("uv", "run", "-q", "--no-project", "--with", "boto3", "python", "-c", client)
	cmd.Env = mergeEnv(os.Environ(), s.env)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("boto3: %v\n%s", err, out)
	}
	if len(got) < 5 { // S3 retries: the fake answers JSON, not XML
		t.Fatalf("upstream got %d requests, want 5: %+v", len(got), got)
	}
	reqs, _ := json.Marshal(got)
	verify := `
import json, sys
from botocore.auth import SigV4Auth, S3SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
creds = Credentials("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "FwoGZXIvYXdzEXAMPLE")
bad = 0
for r in json.load(sys.stdin):
    h = r["Headers"]; auth = h["authorization"]
    scope = auth.split("Credential=")[1].split(",")[0].split("/")
    signed = auth.split("SignedHeaders=")[1].split(",")[0].split(";")
    url = "https://" + r["Host"] + r["Path"] + ("?" + r["Query"] if r["Query"] else "")
    req = AWSRequest(method=r["Method"], url=url, data=r["Body"].encode(), headers={k: h[k] for k in signed})
    req.context["timestamp"] = h["x-amz-date"]
    a = (S3SigV4Auth if scope[3] == "s3" else SigV4Auth)(creds, scope[3], scope[2])
    sig = a.signature(a.string_to_sign(req, a.canonical_request(req)), req)
    ok = auth.endswith("Signature=" + sig) and scope[0] == "AKIDEXAMPLE" and h.get("x-amz-security-token") == "FwoGZXIvYXdzEXAMPLE"
    print("ok " if ok else "BAD", r["Method"], r["Host"], r["Path"], r["Query"])
    bad += not ok
sys.exit(bad)
`
	v := exec.Command("uv", "run", "-q", "--no-project", "--with", "boto3", "python", "-c", verify)
	v.Stdin = strings.NewReader(string(reqs))
	out, err := v.CombinedOutput()
	t.Logf("botocore:\n%s", out)
	if err != nil {
		t.Fatal("botocore rejected a signature")
	}
	for _, want := range []string{"s3.us-west-2.amazonaws.com /my-bucket/k/x%20y%2Bz%3D.txt", "sts.us-west-2.amazonaws.com /", "bedrock-runtime.us-west-2.amazonaws.com /model/anthropic.claude%3A0/invoke", "dynamodb.us-west-2.amazonaws.com /"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("no request to %s", want)
		}
	}
}
