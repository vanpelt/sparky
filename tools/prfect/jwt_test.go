package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func pemOf(t *testing.T, key any) string {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// verifyJWT checks tok's signature with pub and returns its claims.
func verifyJWT(t *testing.T, tok string, pub any) map[string]any {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", tok)
	}
	signing := []byte(parts[0] + "." + parts[1])
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sum := sha256.Sum256(signing)
	ok := false
	switch k := pub.(type) {
	case *rsa.PublicKey:
		ok = rsa.VerifyPKCS1v15(k, crypto.SHA256, sum[:], sig) == nil
	case *ecdsa.PublicKey:
		ok = len(sig) == 64 && ecdsa.Verify(k, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
	case ed25519.PublicKey:
		ok = ed25519.Verify(k, signing, sig)
	case []byte:
		m := hmac.New(sha256.New, k)
		m.Write(signing)
		ok = hmac.Equal(m.Sum(nil), sig)
	}
	if !ok {
		t.Fatalf("signature doesn't verify: %s", tok)
	}
	var claims map[string]any
	b, _ := base64.RawURLEncoding.DecodeString(parts[1])
	json.Unmarshal(b, &claims)
	return claims
}

func jwtCred(t *testing.T, secret, alg string) (*credential, error) {
	body, _ := json.Marshal(map[string]any{"v": 1, "sign": "jwt", "secret": secret, "hosts": []string{"api.example.com"},
		"header": "Authorization: Bearer {secret}", "jwt": map[string]any{"alg": alg, "kid": "K1", "claims": map[string]any{"iss": "me", "aud": "them"}, "ttl": 1200}})
	return parseCredential(5, SealMeta{Name: "jwt", Kind: credentialKind}, body)
}

func TestJWTAlgorithms(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, edk, _ := ed25519.GenerateKey(rand.Reader)
	for alg, keys := range map[string][2]any{
		"RS256": {pemOf(t, rk), &rk.PublicKey},
		"ES256": {pemOf(t, ek), &ek.PublicKey},
		"EdDSA": {pemOf(t, edk), edk.Public()},
		"HS256": {"shared-secret", []byte("shared-secret")},
	} {
		c, err := jwtCred(t, keys[0].(string), alg)
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		p, _ := newCredProxy([]*credential{c}, time.Time{})
		tok, err := p.mintJWT(c)
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		claims := verifyJWT(t, tok, keys[1])
		if claims["iss"] != "me" || claims["aud"] != "them" || claims["exp"].(float64)-claims["iat"].(float64) != 1230 {
			t.Errorf("%s: claims %v", alg, claims)
		}
		if again, _ := p.mintJWT(c); again != tok {
			t.Errorf("%s: a new token for every request", alg)
		}
	}
	if _, err := jwtCred(t, pemOf(t, ek), "RS256"); err == nil {
		t.Error("an EC key was accepted for RS256")
	}
	if _, err := jwtCred(t, "x", "none"); err == nil {
		t.Error(`alg "none" was accepted`)
	}
}

// The proxy adds the header with a fresh token, or swaps the placeholder
// for one: the command never sees the key.
func TestRunMintsJWTIntoTheHeader(t *testing.T) {
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	r := newRig(t, func(c *credential) {
		c.Sign, c.Secret, c.Header = signJWT, pemOf(t, ek), "Authorization: Bearer {secret}"
		c.JWT = &jwtSpec{Alg: "ES256", Claims: map[string]any{"iss": "me"}}
		if err := parseJWTSpec(c); err != nil {
			t.Fatal(err)
		}
	})
	_, got, _ := r.get(t, r.client(r.p.nonce), "https://api.example.test:"+r.port+"/", nil)
	tok, ok := strings.CutPrefix(got["auth"], "Bearer ")
	if !ok || verifyJWT(t, tok, &ek.PublicKey)["iss"] != "me" {
		t.Fatalf("added header %q", got["auth"])
	}
	_, got, _ = r.get(t, r.client(r.p.nonce), "https://api.example.test:"+r.port+"/", map[string]string{"Authorization": "Bearer " + r.cred.placeholder})
	if got["auth"] != "Bearer "+tok {
		t.Fatalf("placeholder swap: %q, want the same token", got["auth"])
	}
}
