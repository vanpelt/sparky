package main

// How a sandbox says who it is: an OIDC token from the platform it runs on
// (GitHub Actions, Kubernetes, a sandbox service), checked against that
// platform's published keys. The same thing cloud providers call workload
// identity federation. See docs/SANDBOXES.md.

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	maxIdentityToken = 16 << 10
	jwksFresh        = time.Hour        // how long keys are used before they're fetched again
	jwksStale        = 24 * time.Hour   // and how long if the issuer can't be reached
	jwksRetry        = 30 * time.Second // between fetches, whatever tokens turn up
	tokenLeeway      = 30 * time.Second
)

// identityIssuer is one platform the broker believes.
type identityIssuer struct {
	Issuer string `json:"issuer"`
	// JWKS is where its keys are. Left out: from its discovery document.
	JWKS string `json:"jwks_uri,omitempty"`
	// ID is the claim that names one sandbox and is never reused.
	ID string `json:"id"`
	// SharedToken: several processes in a sandbox may present the same token
	// (the platform writes one to a file). Off, a token works only for the
	// first connector that presents it.
	SharedToken bool `json:"shared_token,omitempty"`

	mu      sync.Mutex
	keys    map[string]crypto.PublicKey
	fetched time.Time // the last fetch that worked
	tried   time.Time
}

// identity is a sandbox, as its platform vouches for it.
type identity struct {
	issuer  *identityIssuer
	id      string
	claims  map[string]any
	expires time.Time
}

// key identifies the sandbox across issuers.
func (id *identity) key() string { return id.issuer.Issuer + "\x00" + id.id }

func secureURL(raw string) error {
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return err
	case u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "":
		return fmt.Errorf("%q isn't a plain https:// URL", raw)
	case u.Scheme == "https", u.Scheme == "http" && isLoopbackHost(u.Hostname()):
		return nil
	}
	return fmt.Errorf("%q must be https://", raw)
}

func (i *identityIssuer) check() error {
	if err := secureURL(i.Issuer); err != nil {
		return fmt.Errorf("issuer: %v", err)
	}
	if i.JWKS != "" {
		if err := secureURL(i.JWKS); err != nil {
			return fmt.Errorf("jwks_uri: %v", err)
		}
	}
	if i.ID == "" {
		return fmt.Errorf(`issuer %s needs "id": the claim that names one sandbox and is never reused (for example "sandbox_id")`, i.Issuer)
	}
	return nil
}

var identityHTTP = &http.Client{
	Timeout:       10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("it redirected") },
}

func identityJSON(ctx context.Context, u string, v any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return err
	}
	resp, err := identityHTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %s", u, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

func (i *identityIssuer) fetch(ctx context.Context) (map[string]crypto.PublicKey, error) {
	uri := i.JWKS
	if uri == "" {
		var doc struct {
			Issuer string `json:"issuer"`
			JWKS   string `json:"jwks_uri"`
		}
		if err := identityJSON(ctx, strings.TrimSuffix(i.Issuer, "/")+"/.well-known/openid-configuration", &doc); err != nil {
			return nil, err
		}
		if doc.Issuer != i.Issuer {
			return nil, fmt.Errorf("its discovery document is for %q", doc.Issuer)
		}
		if err := secureURL(doc.JWKS); err != nil {
			return nil, fmt.Errorf("jwks_uri: %v", err)
		}
		uri = doc.JWKS
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := identityJSON(ctx, uri, &set); err != nil {
		return nil, err
	}
	out := map[string]crypto.PublicKey{}
	for _, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if pub, err := k.public(); err == nil { // kinds we don't know are skipped
			out[k.Kid] = pub
		}
	}
	if len(out) == 0 {
		return nil, errors.New("it publishes no key prfect can use")
	}
	return out, nil
}

// key finds the issuer's key kid, fetching its keys when they're old or this
// one is new. Tokens can't make it fetch more often than jwksRetry.
func (i *identityIssuer) key(ctx context.Context, kid string) (crypto.PublicKey, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	find := func() crypto.PublicKey {
		if kid == "" && len(i.keys) == 1 {
			for _, k := range i.keys {
				return k
			}
		}
		if kid == "" {
			return nil
		}
		return i.keys[kid]
	}
	age := time.Since(i.fetched)
	if k := find(); k != nil && age < jwksFresh {
		return k, nil
	}
	var err error
	if time.Since(i.tried) >= jwksRetry {
		i.tried = time.Now()
		var keys map[string]crypto.PublicKey
		if keys, err = i.fetch(ctx); err == nil {
			i.keys, i.fetched = keys, time.Now()
			age = 0
		}
	}
	if k := find(); k != nil && age < jwksStale {
		return k, nil
	}
	if err != nil {
		return nil, fmt.Errorf("couldn't get %s's keys: %v", i.Issuer, err)
	}
	return nil, fmt.Errorf("%s has no key %q", i.Issuer, kid)
}

type jwk struct {
	Kty, Kid, Use, Crv, N, E, X, Y string
}

func (k jwk) public() (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		n, err := unb64u(k.N)
		if err != nil {
			return nil, err
		}
		e, err := unb64u(k.E)
		if err != nil {
			return nil, err
		}
		exp := new(big.Int).SetBytes(e)
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n)}
		if !exp.IsInt64() || exp.Int64() < 3 || exp.Int64() > 1<<31-1 || pub.N.BitLen() < 2048 || pub.N.BitLen() > 8192 {
			return nil, errors.New("weak or odd RSA key")
		}
		pub.E = int(exp.Int64())
		return pub, nil
	case "EC":
		curve, ok := map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384()}[k.Crv]
		if !ok {
			return nil, fmt.Errorf("unknown curve %q", k.Crv)
		}
		x, err := unb64u(k.X)
		if err != nil {
			return nil, err
		}
		y, err := unb64u(k.Y)
		if err != nil {
			return nil, err
		}
		n := (curve.Params().BitSize + 7) / 8
		if len(x) != n || len(y) != n {
			return nil, errors.New("malformed EC key")
		}
		return ecdsa.ParseUncompressedPublicKey(curve, append(append([]byte{4}, x...), y...))
	case "OKP":
		x, err := unb64u(k.X)
		if err != nil || k.Crv != "Ed25519" || len(x) != ed25519.PublicKeySize {
			return nil, errors.New("malformed OKP key")
		}
		return ed25519.PublicKey(x), nil
	}
	return nil, fmt.Errorf("unknown key type %q", k.Kty)
}

// verifyIdentity checks a sandbox's token: signed by an issuer we believe,
// for this broker, and current.
func verifyIdentity(ctx context.Context, issuers []*identityIssuer, audience, token string) (*identity, error) {
	if token == "" || len(token) > maxIdentityToken {
		return nil, errors.New("no identity token, or too long to be one")
	}
	var from *identityIssuer
	claims := jwt.MapClaims{}
	p := jwt.NewParser(
		jwt.WithValidMethods([]string{"RS256", "ES256", "ES384", "EdDSA"}),
		jwt.WithAudience(audience), jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithLeeway(tokenLeeway))
	_, err := p.ParseWithClaims(token, claims, func(t *jwt.Token) (any, error) {
		iss, _ := claims.GetIssuer()
		for _, i := range issuers {
			if i.Issuer == iss {
				from = i
			}
		}
		if from == nil {
			return nil, fmt.Errorf("this broker doesn't know the issuer %q", iss)
		}
		kid, _ := t.Header["kid"].(string)
		k, err := from.key(ctx, kid)
		if err != nil {
			return nil, err
		}
		// jwt matches the algorithm to the kind of key; the curve is ours.
		if ec, ok := k.(*ecdsa.PublicKey); ok && (t.Method.Alg() == "ES256") != (ec.Curve == elliptic.P256()) {
			return nil, fmt.Errorf("the key isn't for %s", t.Method.Alg())
		}
		return k, nil
	})
	if err != nil {
		return nil, err
	}
	exp, err := claims.GetExpirationTime()
	if err != nil {
		return nil, err
	}
	ids := claimValues(claims, from.ID)
	if len(ids) != 1 || ids[0] == "" {
		return nil, fmt.Errorf("the token doesn't name one sandbox in its %q claim", from.ID)
	}
	return &identity{issuer: from, id: ids[0], claims: claims, expires: exp.Time}, nil
}

// claimValues reads a claim: its string, or each string of a list. A name
// that starts with "/" is a JSON pointer, for nested claims
// ("/kubernetes.io/pod/uid"). Anything else has no values, so never matches.
func claimValues(claims map[string]any, name string) []string {
	var v any = claims
	parts := []string{name}
	if strings.HasPrefix(name, "/") {
		parts = strings.Split(name[1:], "/")
		for i, p := range parts {
			parts[i] = strings.ReplaceAll(strings.ReplaceAll(p, "~1", "/"), "~0", "~")
		}
	}
	for _, p := range parts {
		switch m := v.(type) {
		case map[string]any:
			v = m[p]
		case jwt.MapClaims:
			v = m[p]
		default:
			return nil
		}
	}
	switch v := v.(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, e := range v {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
