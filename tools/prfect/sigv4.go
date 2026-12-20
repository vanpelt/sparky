package main

// AWS credentials (sign: "aws-sigv4"). An AWS SDK never sends its secret: it
// signs each request with it (Signature Version 4). So the command gets a
// placeholder access key ID and a throwaway secret, signs with those, and
// the proxy signs the request again with the real key, keeping the headers
// the SDK chose to sign. Nothing to swap, so nothing for a placeholder to
// leak into.
//
// By default it's lent by base URL, with no CA: AWS_ENDPOINT_URL points
// every service at $PRFECT_RUN_BASE/aws, and the proxy finds the real host
// from the region and service the SDK signed for. A few services sign under
// another service's name (bedrock-runtime signs as "bedrock"), so they get
// their own AWS_ENDPOINT_URL_<SERVICE>, naming the host: /aws=bedrock-runtime.

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const signAWS = "aws-sigv4"

var awsKeyID = regexp.MustCompile(`^[A-Z0-9]{8,128}$`)

// awsPlaceholder looks like an access key ID (AKIA + 16), so SDKs that check
// the shape are happy. It's never part of the real one.
func awsPlaceholder() string {
	return "AKIAPRFECT" + strings.ToUpper(randHex(5))
}

// awsSecretStandIn is what the command signs with. It isn't secret: the
// proxy ignores the client's signature and makes its own.
const awsSecretStandIn = "prfect-placeholder-not-a-secret-key-000000"

// awsEndpointOverrides: services whose host doesn't start with the name they
// sign under, by the variable the SDKs read for them.
var awsEndpointOverrides = map[string]string{
	"AWS_ENDPOINT_URL_BEDROCK_RUNTIME":       "bedrock-runtime",
	"AWS_ENDPOINT_URL_BEDROCK_AGENT_RUNTIME": "bedrock-agent-runtime",
	"AWS_ENDPOINT_URL_BEDROCK_AGENT":         "bedrock-agent",
	"AWS_ENDPOINT_URL_SAGEMAKER_RUNTIME":     "runtime.sagemaker",
}

// awsGlobal: services with one endpoint for every region.
var awsGlobal = map[string]bool{"iam": true, "route53": true, "cloudfront": true}

// awsEnv is what a command needs to use an AWS credential: the placeholder
// key, and unless it's intercepted, the base URLs.
func awsEnv(c *credential, base string) []string {
	// A session token from your shell would go out with the placeholder
	// key: blank it. The proxy adds the credential's own, if it has one.
	env := []string{"AWS_ACCESS_KEY_ID=" + c.placeholder, "AWS_SECRET_ACCESS_KEY=" + awsSecretStandIn, "AWS_SESSION_TOKEN=", "AWS_SECURITY_TOKEN="}
	if c.intercepted() {
		return env
	}
	env = append(env, "AWS_ENDPOINT_URL="+base+"/aws")
	keys := make([]string, 0, len(awsEndpointOverrides))
	for k := range awsEndpointOverrides {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		env = append(env, k+"="+base+"/aws="+awsEndpointOverrides[k])
	}
	return env
}

// awsBaseHost resolves a base URL's first segment, "aws" or "aws=<prefix>",
// to the real host, from the region and service r was signed for. ok is
// false for any other segment: an ordinary host.
func awsBaseHost(seg string, r *http.Request) (host string, ok bool, err error) {
	prefix, named := strings.CutPrefix(seg, "aws=")
	if !named {
		if seg != "aws" {
			return "", false, nil
		}
		prefix = ""
	}
	if named && !regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`).MatchString(prefix) {
		return "", true, fmt.Errorf("%q isn't an AWS endpoint name", prefix)
	}
	scope, err := awsScope(r)
	if err != nil {
		return "", true, err
	}
	region, service := scope[2], scope[3]
	if prefix == "" {
		prefix = service
	}
	domain := "amazonaws.com"
	if strings.HasPrefix(region, "cn-") {
		domain = "amazonaws.com.cn"
	}
	if awsGlobal[prefix] {
		return prefix + "." + domain, true, nil
	}
	return prefix + "." + region + "." + domain, true, nil
}

// awsScope is the credential scope a request was signed with: key ID, date,
// region, service.
func awsScope(r *http.Request) ([]string, error) {
	auth, err := parseAWSAuth(r.Header.Get("Authorization"))
	if err != nil {
		return nil, err
	}
	return auth.scope, nil
}

type awsAuth struct {
	scope         []string // key ID, date, region, service ("aws4_request" dropped)
	signedHeaders []string
}

var errNotSigV4 = errors.New("the request isn't signed with AWS Signature Version 4 (an AWS SDK with $AWS_ACCESS_KEY_ID set signs it)")

func parseAWSAuth(h string) (*awsAuth, error) {
	rest, ok := strings.CutPrefix(h, "AWS4-HMAC-SHA256 ")
	if !ok {
		return nil, errNotSigV4
	}
	a := &awsAuth{}
	for _, part := range strings.Split(rest, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		switch k {
		case "Credential":
			s := strings.Split(v, "/")
			if len(s) != 5 || s[4] != "aws4_request" {
				return nil, errors.New("malformed SigV4 credential scope")
			}
			a.scope = s[:4]
		case "SignedHeaders":
			a.signedHeaders = strings.Split(strings.ToLower(v), ";")
		}
	}
	if a.scope == nil || len(a.signedHeaders) == 0 {
		return nil, errNotSigV4
	}
	return a, nil
}

// resignAWS signs r again with c's real key, keeping the date, scope and
// signed headers the client chose. r's URL and Host are already the real
// host's.
func resignAWS(r *http.Request, c *credential) error {
	if r.URL.Query().Has("X-Amz-Credential") {
		return errors.New("presigned URLs aren't supported: they'd point at this proxy, not AWS")
	}
	auth, err := parseAWSAuth(r.Header.Get("Authorization"))
	if err != nil {
		return err
	}
	if auth.scope[0] != c.placeholder {
		return errors.New("the request is signed with another access key, not this run's")
	}
	date := r.Header.Get("X-Amz-Date")
	if len(date) < 8 || date[:8] != auth.scope[1] {
		return errors.New("X-Amz-Date is missing or doesn't match the signature's date")
	}
	service := auth.scope[3]

	payload := r.Header.Get("X-Amz-Content-Sha256")
	switch {
	case strings.HasPrefix(payload, "STREAMING-AWS4-HMAC-SHA256"), strings.HasPrefix(payload, "STREAMING-AWS4-ECDSA"):
		// Each chunk carries a signature chained from the request's.
		return errors.New("chunk-signed uploads aren't supported yet: the SDK signs each chunk with the placeholder key")
	case payload == "":
		var body []byte
		if r.Body != nil && r.Body != http.NoBody {
			if body, err = io.ReadAll(r.Body); err != nil {
				return err
			}
			r.Body.Close()
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		sum := sha256.Sum256(body)
		payload = hex.EncodeToString(sum[:])
	}

	signed := slices.Clone(auth.signedHeaders)
	if c.AWSSessionToken != "" {
		r.Header.Set("X-Amz-Security-Token", c.AWSSessionToken)
		if !slices.Contains(signed, "x-amz-security-token") {
			signed = append(signed, "x-amz-security-token")
			sort.Strings(signed)
		}
	} else if r.Header.Get("X-Amz-Security-Token") != "" {
		// Not this credential's: a token the command found elsewhere.
		r.Header.Del("X-Amz-Security-Token")
		signed = slices.DeleteFunc(signed, func(h string) bool { return h == "x-amz-security-token" })
	}

	// The path as it goes upstream, encoded the way SigV4 wants it.
	// Split the path as sent, so an encoded "/" inside a segment (a
	// Bedrock inference profile's ARN) stays one segment.
	segs := strings.Split(r.URL.EscapedPath(), "/")
	for i, s := range segs {
		if u, err := url.PathUnescape(s); err == nil {
			s = u
		}
		segs[i] = awsEscape(s)
	}
	path := strings.Join(segs, "/")
	if path == "" {
		path = "/"
	}
	r.URL.RawPath = path
	canonPath := path
	if service != "s3" { // everything but S3 encodes the path a second time
		for i, s := range segs {
			segs[i] = awsEscape(s)
		}
		canonPath = strings.Join(segs, "/")
		if canonPath == "" {
			canonPath = "/"
		}
	}

	var canonHeaders strings.Builder
	for _, name := range signed {
		var v string
		switch name {
		case "host":
			v = r.Host
		case "content-length":
			v = r.Header.Get("Content-Length")
			if v == "" {
				v = strconv.FormatInt(r.ContentLength, 10)
			}
		default:
			vals := r.Header.Values(name)
			for i := range vals {
				vals[i] = strings.Join(strings.Fields(vals[i]), " ")
			}
			v = strings.Join(vals, ",")
		}
		canonHeaders.WriteString(name + ":" + v + "\n")
	}

	canonical := strings.Join([]string{r.Method, canonPath, awsCanonicalQuery(r.URL.RawQuery), canonHeaders.String(), strings.Join(signed, ";"), payload}, "\n")
	scope := strings.Join([]string{auth.scope[1], auth.scope[2], service, "aws4_request"}, "/")
	sum := sha256.Sum256([]byte(canonical))
	toSign := "AWS4-HMAC-SHA256\n" + date + "\n" + scope + "\n" + hex.EncodeToString(sum[:])

	key := hmacSHA256([]byte("AWS4"+c.Secret), auth.scope[1])
	for _, part := range []string{auth.scope[2], service, "aws4_request"} {
		key = hmacSHA256(key, part)
	}
	sig := hex.EncodeToString(hmacSHA256(key, toSign))
	r.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s", c.AWSAccessKeyID, scope, strings.Join(signed, ";"), sig))
	return nil
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

// awsCanonicalQuery sorts the query by name, then value, each encoded the
// SigV4 way.
func awsCanonicalQuery(raw string) string {
	if raw == "" {
		return ""
	}
	type pair struct{ k, v string }
	var pairs []pair
	for _, kv := range strings.Split(raw, "&") {
		if kv == "" {
			continue
		}
		k, v, _ := strings.Cut(kv, "=")
		pairs = append(pairs, pair{awsEscape(awsUnescape(k)), awsEscape(awsUnescape(v))})
	}
	// By encoded name, then value: sorting "a=1" against "a0=2" as whole
	// strings would put a0 first.
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	out := make([]string, len(pairs))
	for i, p := range pairs {
		out[i] = p.k + "=" + p.v
	}
	return strings.Join(out, "&")
}

// awsUnescape undoes percent-encoding, leaving "+" alone (SDKs send a
// space as %20, and AWS reads "+" as itself).
func awsUnescape(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(n))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// awsEscape is SigV4's URI encoding: everything but A-Z a-z 0-9 - _ . ~ as
// %XX, uppercase. A path segment has no "/" in it, so slash isn't special.
func awsEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if 'A' <= ch && ch <= 'Z' || 'a' <= ch && ch <= 'z' || '0' <= ch && ch <= '9' || ch == '-' || ch == '_' || ch == '.' || ch == '~' {
			b.WriteByte(ch)
		} else {
			fmt.Fprintf(&b, "%%%02X", ch)
		}
	}
	return b.String()
}
