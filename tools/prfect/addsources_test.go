package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestFindAWSSource(t *testing.T) {
	dir := t.TempDir()
	creds, cfg := filepath.Join(dir, "credentials"), filepath.Join(dir, "config")
	must(t, os.WriteFile(creds, []byte("[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI\n\n[temp]\naws_access_key_id=ASIAXXXXXXXXXXXX1234\naws_secret_access_key=x\naws_session_token=y\n\n[empty]\nregion=us-east-1\n"), 0o600))
	must(t, os.WriteFile(cfg, []byte("[profile work]\nsso_session = corp\n[profile admin]\nrole_arn = arn:aws:iam::1:role/x\n[default]\nregion = us-west-2\n"), 0o600))
	a := findAWSSourceIn(creds, "~/.aws/credentials", cfg)
	if len(a.Profiles) != 2 || a.Profiles[0] != (awsProfile{Name: "default", KeyID: "AKIA…MPLE"}) || a.Profiles[1] != (awsProfile{Name: "temp", KeyID: "ASIA…1234", Session: true}) {
		t.Fatalf("profiles: %+v", a.Profiles)
	}
	if !slices.Equal(a.SSO, []string{"work", "admin"}) {
		t.Fatalf("sign-in profiles: %v", a.SSO)
	}
}

func TestFindGoogleSource(t *testing.T) {
	dir := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(dir, "configurations"), 0o700))
	must(t, os.WriteFile(filepath.Join(dir, "application_default_credentials.json"), []byte(`{"type":"authorized_user","client_id":"x","client_secret":"y","refresh_token":"1//secret","quota_project_id":"quota-p"}`), 0o600))
	must(t, os.WriteFile(filepath.Join(dir, "active_config"), []byte("work\n"), 0o600))
	must(t, os.WriteFile(filepath.Join(dir, "configurations", "config_work"), []byte("[core]\naccount = me@example.com\nproject = proj-1\n"), 0o600))
	g := findGoogleSourceIn(dir, "~/.config/gcloud")
	if g.ADC == nil || g.ADC.Type != "authorized_user" || !g.ADC.Lends || g.ADC.Project != "quota-p" || g.Account != "me@example.com" || g.Project != "proj-1" {
		t.Fatalf("got %+v %+v", g, g.ADC)
	}
	if g.ADC.File != "~/.config/gcloud/application_default_credentials.json" {
		t.Fatalf("file %q", g.ADC.File)
	}
}

func TestInspectKey(t *testing.T) {
	pemOf := func(typ string, der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}) }
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	pk8 := func(k any) []byte { b, _ := x509.MarshalPKCS8PrivateKey(k); return b }
	ecDER, _ := x509.MarshalECPrivateKey(p256)
	for name, c := range map[string]struct {
		pem       []byte
		alg, kind string
	}{
		"App Store Connect .p8": {pemOf("PRIVATE KEY", pk8(p256)), "ES256", "EC P-256"},
		"SEC1 P-256":            {pemOf("EC PRIVATE KEY", ecDER), "ES256", "EC P-256"},
		"P-384":                 {pemOf("PRIVATE KEY", pk8(p384)), "ES384", "EC P-384"},
		"RSA PKCS1":             {pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaKey)), "RS256", "RSA 2048"},
		"Ed25519":               {pemOf("PRIVATE KEY", pk8(ed)), "EdDSA", "Ed25519"},
	} {
		k := inspectKey(c.pem)
		if k.Error != "" || !slices.Equal(k.Algs, []string{c.alg}) || k.Type != c.kind {
			t.Errorf("%s: %+v", name, k)
		}
	}
	if k := inspectKey([]byte("not a key")); k.Error == "" {
		t.Error("a non-key read as a key")
	}
	if k := inspectKey(pemOf("ENCRYPTED PRIVATE KEY", []byte("x"))); !strings.Contains(k.Error, "encrypted") {
		t.Errorf("encrypted: %+v", k)
	}
}

// The audit reads the files prfect add will: the overrides win.
func TestAuditHonoursAWSAndGcloudOverrides(t *testing.T) {
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, ".aws"), 0o700)
	os.WriteFile(filepath.Join(home, ".aws", "credentials"), []byte("[default]\naws_access_key_id = AKIAHOMEHOMEHOMEHOME\naws_secret_access_key = x\n"), 0o600)
	other := filepath.Join(t.TempDir(), "creds")
	os.WriteFile(other, []byte("[default]\naws_access_key_id = AKIAOVEROVEROVEROVER\naws_secret_access_key = y\n"), 0o600)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", other)
	gdir := t.TempDir()
	os.WriteFile(filepath.Join(gdir, "application_default_credentials.json"), []byte(`{"type":"authorized_user","client_id":"a","client_secret":"b","refresh_token":"c"}`), 0o600)
	t.Setenv("CLOUDSDK_CONFIG", gdir)
	var aws, google bool
	for _, f := range auditFiles(home) {
		if strings.HasPrefix(f.What, "an AWS") {
			aws = true
			if !strings.Contains(f.What, "AKIA…OVER") || strings.Contains(f.Where, "~/.aws") {
				t.Errorf("AWS finding from the wrong file: %+v", f)
			}
		}
		if strings.HasPrefix(f.What, "Google Cloud") {
			google = strings.HasPrefix(f.Where, gdir) || strings.Contains(f.Where, filepath.Base(gdir))
		}
	}
	if !aws || !google {
		t.Fatalf("aws %v google %v", aws, google)
	}
}
