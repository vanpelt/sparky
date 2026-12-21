package main

// JWT credentials (sign: "jwt"). Some APIs want a short-lived JWT signed
// with a private key you hold: App Store Connect, Snowflake key-pair auth,
// a GitHub App, Tableau connected apps. The secret is the key; the proxy
// mints a fresh token whenever a request needs one and puts it where the
// credential's header (or placeholder) says, so the command never holds
// the key, and holds a token only as long as its exp.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"strings"
	"time"
)

const signJWT = "jwt"

// jwtSpec is how a credential's token is made.
type jwtSpec struct {
	Alg    string         `json:"alg"`              // RS256, ES256, ES384, EdDSA or HS256
	Kid    string         `json:"kid,omitempty"`    // the key's ID, in the token's header
	Claims map[string]any `json:"claims,omitempty"` // iss, sub, aud…: iat and exp are added
	TTL    int            `json:"ttl,omitempty"`    // seconds until exp: default 300, at most 3600
	JTI    bool           `json:"jti,omitempty"`    // a random jti in each token

	key any // the parsed private key ([]byte for HS256)
}

func parseJWTSpec(c *credential) error {
	s := c.JWT
	switch s.Alg {
	case "RS256", "ES256", "ES384", "EdDSA", "HS256":
	default:
		return fmt.Errorf("jwt alg %q: use RS256, ES256, ES384, EdDSA or HS256", s.Alg)
	}
	if s.TTL == 0 {
		s.TTL = 300
	}
	if s.TTL < 1 || s.TTL > 3600 {
		return errors.New("jwt ttl is seconds, from 1 to 3600")
	}
	for k := range s.Claims {
		if k == "iat" || k == "exp" {
			return fmt.Errorf("jwt claims can't set %s: it's made for each token", k)
		}
	}
	if c.Secret == "catalog" { // the broker's shape: no key to check
		return nil
	}
	if s.Alg == "HS256" {
		s.key = []byte(c.Secret)
		return nil
	}
	block, _ := pem.Decode([]byte(c.Secret))
	if block == nil {
		return errors.New("the secret isn't a PEM private key")
	}
	var key any
	var err error
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	}
	if err != nil {
		return fmt.Errorf("the private key doesn't parse: %v", err)
	}
	ok := false
	switch k := key.(type) {
	case *rsa.PrivateKey:
		ok = s.Alg == "RS256"
	case *ecdsa.PrivateKey:
		ok = s.Alg == "ES256" && k.Curve.Params().BitSize == 256 || s.Alg == "ES384" && k.Curve.Params().BitSize == 384
	case ed25519.PrivateKey:
		ok = s.Alg == "EdDSA"
	}
	if !ok {
		return fmt.Errorf("a %T can't sign %s (RS256: RSA, ES256/ES384: P-256/P-384, EdDSA: Ed25519, HS256: a shared secret)", key, s.Alg)
	}
	s.key = key
	return nil
}

type jwtTok struct {
	value string
	until time.Time
}

// mintJWT is c's current token: a new one once the last has under a
// minute left.
func (p *credProxy) mintJWT(c *credential) (string, error) {
	p.mu.Lock()
	key := c.fingerprint() // not its id alone: an item that changed keeps its id
	if t, ok := p.jwts[key]; ok && time.Until(t.until) > time.Minute && !c.JWT.JTI {
		p.mu.Unlock()
		return t.value, nil
	}
	p.mu.Unlock()
	s := c.JWT
	now := time.Now()
	claims := map[string]any{}
	for k, v := range s.Claims {
		claims[k] = v
	}
	claims["iat"] = now.Add(-30 * time.Second).Unix() // a little early: clocks drift
	claims["exp"] = now.Add(time.Duration(s.TTL) * time.Second).Unix()
	if s.JTI {
		claims["jti"] = randHex(16)
	}
	tok, err := signJWTWith(s.Alg, s.Kid, s.key, claims)
	if err != nil {
		return "", err
	}
	p.mu.Lock()
	if p.jwts == nil {
		p.jwts = map[string]jwtTok{}
	}
	p.jwts[key] = jwtTok{tok, now.Add(time.Duration(s.TTL) * time.Second)}
	p.mu.Unlock()
	return tok, nil
}

func signJWTWith(alg, kid string, key any, claims map[string]any) (string, error) {
	hdr := map[string]string{"alg": alg, "typ": "JWT"}
	if kid != "" {
		hdr["kid"] = kid
	}
	h, _ := json.Marshal(hdr)
	c, _ := json.Marshal(claims)
	enc := base64.RawURLEncoding
	signing := enc.EncodeToString(h) + "." + enc.EncodeToString(c)
	digest := func(h hash.Hash) []byte { h.Write([]byte(signing)); return h.Sum(nil) }
	var sig []byte
	var err error
	switch k := key.(type) {
	case *rsa.PrivateKey:
		sig, err = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, digest(sha256.New()))
	case *ecdsa.PrivateKey:
		d := digest(sha256.New())
		if alg == "ES384" {
			d = digest(sha512.New384())
		}
		var r, s *big.Int
		if r, s, err = ecdsa.Sign(rand.Reader, k, d); err == nil {
			n := (k.Curve.Params().BitSize + 7) / 8 // JWS wants r || s, each padded, not ASN.1
			sig = make([]byte, 2*n)
			r.FillBytes(sig[:n])
			s.FillBytes(sig[n:])
		}
	case ed25519.PrivateKey:
		sig = ed25519.Sign(k, []byte(signing))
	case []byte:
		m := hmac.New(sha256.New, k)
		m.Write([]byte(signing))
		sig = m.Sum(nil)
	default:
		err = errors.New("no key to sign with")
	}
	if err != nil {
		return "", err
	}
	return signing + "." + enc.EncodeToString(sig), nil
}

// jwtClaimsFlag reads --claim name=value; a value that parses as a JSON
// number or array (aud lists) stays one.
func jwtClaimsFlag(kvs []string) (map[string]any, error) {
	out := map[string]any{}
	for _, kv := range kvs {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return nil, fmt.Errorf("--claim %q: want name=value", kv)
		}
		var j any
		if json.Unmarshal([]byte(v), &j) == nil {
			switch j.(type) {
			case float64, []any:
				out[k] = j
				continue
			}
		}
		out[k] = v
	}
	return out, nil
}
