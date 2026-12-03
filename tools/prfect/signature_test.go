package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Software device keys and prfect run's CA are P-384, past the 256-bit curves
// the NSA advisory flags. Secure Enclave keys stay P-256, so the server takes
// both, choosing the curve and hash by key length.
func TestP384Signatures(t *testing.T) {
	t.Run("file device key", func(t *testing.T) {
		key, kf, err := newDeviceKey("file", false)
		must(t, err)
		if kf.Storage != "file" || len(key.Public()) != 97 {
			t.Fatalf("got %s key with a %d-byte pub, want a 97-byte P-384 point", kf.Storage, len(key.Public()))
		}
		msg := deviceAuthMessage("nonce", "device")
		sig, err := key.Sign(msg)
		must(t, err)
		if len(sig) != 96 || !verifyDeviceSig(key.Public(), msg, sig) {
			t.Fatalf("P-384 signature (%d bytes) didn't verify", len(sig))
		}
		if verifyDeviceSig(key.Public(), []byte("other"), sig) || verifyDeviceSig(key.Public(), msg, sig[:64]) {
			t.Fatal("verified a signature over another message, or a truncated one")
		}
		path := filepath.Join(t.TempDir(), "k")
		b, _ := json.Marshal(kf)
		must(t, os.WriteFile(path, b, 0o600))
		again, err := loadDeviceKey(path)
		must(t, err)
		sig2, err := again.Sign(msg)
		must(t, err)
		if !verifyDeviceSig(key.Public(), msg, sig2) {
			t.Fatal("reloaded key's signature didn't verify")
		}
	})

	t.Run("P-256 devices keep working", func(t *testing.T) {
		old := newCurveKey(t, elliptic.P256())
		msg := []byte("m")
		sig, _ := old.Sign(msg)
		if len(old.Public()) != 65 || len(sig) != 64 || !verifyDeviceSig(old.Public(), msg, sig) {
			t.Fatal("P-256 device signature didn't verify")
		}
		// A signature made with one curve never passes for the other's key.
		p384 := newFileKey(t)
		sig384, _ := p384.Sign(msg)
		if verifyDeviceSig(old.Public(), msg, sig384) || verifyDeviceSig(p384.Public(), msg, sig) {
			t.Fatal("a signature crossed curves")
		}
		if verifyDeviceSig(make([]byte, 97), msg, sig384) {
			t.Fatal("verified against a 97-byte non-point")
		}
	})

	t.Run("server signs in both", func(t *testing.T) {
		s := newTestServer(t)
		acct, _ := ecdh.P256().GenerateKey(rand.Reader)
		alice := &User{Handle: []byte("a"), Name: "alice"}
		must(t, s.store.CreateUser(alice))
		must(t, s.store.SetupAccount(alice.ID, defaultSuite, acct.PublicKey().Bytes(), []byte("w"), []byte("r"), []byte("a")))
		must(t, s.store.AddSession("alice", alice.ID))
		if code := s.do("POST", "/api/enroll", "", map[string]any{"pub": b64u(newFileKey(t).Public()), "storage": "secure-enclave"}, nil); code != 400 {
			t.Fatalf("a P-384 key enrolled as a Secure Enclave key: %d", code)
		}
		for _, key := range []*fileKey{newCurveKey(t, elliptic.P256()), newFileKey(t)} {
			var started struct{ ID string }
			if code := s.do("POST", "/api/enroll", "", map[string]any{"pub": b64u(key.Public()), "storage": "file"}, &started); code != 200 {
				t.Fatalf("enroll %d-byte key: %d", len(key.Public()), code)
			}
			if code := s.do("POST", "/api/enroll/"+started.ID+"/approve", "alice", map[string]any{"label": "d", "mac": b64u(make([]byte, 32))}, nil); code != 200 {
				t.Fatalf("approve: %d", code)
			}
			if _, code := s.signIn(started.ID, key); code != 200 {
				t.Fatalf("%d-byte key couldn't sign in: %d", len(key.Public()), code)
			}
		}
	})

	t.Run("run CA", func(t *testing.T) {
		ca, err := newLocalCA([]*credential{{Hosts: []string{"api.example.com"}}}, time.Time{})
		must(t, err)
		if ca.key.Curve != elliptic.P384() || ca.cert.SignatureAlgorithm != x509.ECDSAWithSHA384 {
			t.Fatalf("CA is %s, signs with %s", ca.key.Curve.Params().Name, ca.cert.SignatureAlgorithm)
		}
		leaf, err := ca.leaf("api.example.com")
		must(t, err)
		c, _ := x509.ParseCertificate(leaf.Certificate[0])
		if k, ok := leaf.PrivateKey.(*ecdsa.PrivateKey); !ok || k.Curve != elliptic.P384() || c.SignatureAlgorithm != x509.ECDSAWithSHA384 {
			t.Fatalf("leaf key %T, signed with %s", leaf.PrivateKey, c.SignatureAlgorithm)
		}
		roots := x509.NewCertPool()
		roots.AddCert(ca.cert)
		if _, err := c.Verify(x509.VerifyOptions{DNSName: "api.example.com", Roots: roots}); err != nil {
			t.Fatal(err)
		}
		// And a TLS client accepts it.
		cfg := &tls.Config{Certificates: []tls.Certificate{*leaf}}
		ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
		must(t, err)
		defer ln.Close()
		go func() {
			if c, err := ln.Accept(); err == nil {
				c.(*tls.Conn).Handshake()
				c.Close()
			}
		}()
		conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: roots, ServerName: "api.example.com"})
		must(t, err)
		conn.Close()
	})
}
