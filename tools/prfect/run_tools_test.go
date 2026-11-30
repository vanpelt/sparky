package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestRunWithRealTools runs real HTTP clients under `prfect run`'s proxy,
// against real hosts, with a made-up token. It needs the network, so it only
// runs with PRFECT_TOOLS_TEST=1:
//
//	PRFECT_TOOLS_TEST=1 go test -run RealTools -v
//
// httpbin.org echoes what it receives, which shows the secret arrived; for
// api.github.com, a 401 "Bad credentials" (not a TLS error) shows gh trusted
// the run's CA and sent the swapped token.
func TestRunWithRealTools(t *testing.T) {
	if os.Getenv("PRFECT_TOOLS_TEST") == "" {
		t.Skip("set PRFECT_TOOLS_TEST=1 (uses the network)")
	}
	const fake = "ghp_FAKEprfectTEST0000000000000000000"
	mk := func(id int64, js string) *credential {
		c, err := parseCredential(id, SealMeta{Name: "c", Kind: credentialKind}, []byte(js))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	echo := mk(1, `{"v":1,"secret":"`+fake+`","hosts":["httpbin.org"],"env":"ECHO_TOKEN"}`)
	gh := mk(2, `{"v":1,"secret":"`+fake+`","hosts":["api.github.com"],"env":"GH_TOKEN"}`)
	s, err := startRunSession([]*credential{echo, gh}, time.Time{}, false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()

	run := func(name string, args ...string) (string, error) {
		if _, err := exec.LookPath(name); err != nil {
			t.Logf("%s: not installed, skipped", name)
			return "", nil
		}
		cmd := exec.Command(name, args...)
		cmd.Env = mergeEnv(os.Environ(), s.env)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	echoURL := "https://httpbin.org/anything"
	for _, tc := range []struct {
		tool string
		args []string
	}{
		{"curl", []string{"-sS", "-H", "Authorization: Bearer " + echo.placeholder, echoURL}},
		{"python3", []string{"-c", `import os, urllib.request as u
r = u.Request("` + echoURL + `", headers={"Authorization": "Bearer " + os.environ["ECHO_TOKEN"]})
print(u.urlopen(r).read().decode())`}},
		{"node", []string{"-e", `fetch("` + echoURL + `", { headers: { Authorization: "Bearer " + process.env.ECHO_TOKEN } }).then(r => r.text()).then(console.log, e => { console.error(e.cause || e); process.exit(1) })`}},
	} {
		out, err := run(tc.tool, tc.args...)
		if out == "" && err == nil {
			continue
		}
		switch {
		case err != nil:
			t.Errorf("%s: %v\n%s", tc.tool, err, out)
		case !strings.Contains(out, "Bearer "+fake):
			t.Errorf("%s: httpbin didn't receive the swapped secret:\n%s", tc.tool, out)
		default:
			t.Logf("%s: ok, the secret arrived and the tool only ever saw %s…", tc.tool, echo.placeholder[:24])
		}
	}
	if out, err := run("gh", "api", "user"); out != "" || err != nil {
		if !strings.Contains(out, "Bad credentials") {
			t.Errorf("gh: want GitHub's 401 for the fake token (proving TLS and the swap worked), got %v:\n%s", err, out)
		} else {
			t.Logf("gh: ok, GitHub answered 401 Bad credentials for the fake token over the intercepted TLS")
		}
	}
	if s.proxy.used["c → httpbin.org"] == 0 || s.proxy.used["c → api.github.com"] == 0 {
		t.Errorf("usage: %v", s.proxy.used)
	}
	// A tool asking for some other host goes straight through, untouched.
	if out, err := run("curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "https://example.com/"); err != nil || out != "200" {
		t.Errorf("curl to a non-credential host through the tunnel: %v %q", err, out)
	}
}

// TestRunInDocker runs a container under `prfect run --docker`: a tiny static
// Go client in a FROM scratch image (built here, nothing pulled), so the only
// way it can trust the proxy is the mounted CA bundle, and the only way it
// can find it is the env file.
func TestRunInDocker(t *testing.T) {
	if os.Getenv("PRFECT_TOOLS_TEST") == "" {
		t.Skip("set PRFECT_TOOLS_TEST=1 (uses the network and Docker)")
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Skip("docker isn't running")
	}
	arch, _ := exec.Command("docker", "info", "--format", "{{.Architecture}}").Output()
	goarch := map[string]string{"aarch64": "arm64", "arm64": "arm64", "x86_64": "amd64"}[strings.TrimSpace(string(arch))]
	if goarch == "" {
		t.Skipf("unknown docker architecture %q", arch)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module client\ngo 1.22\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "main.go"), []byte(`package main

import ("fmt"; "io"; "net/http"; "os")

func main() {
	req, _ := http.NewRequest("GET", os.Args[1], nil)
	req.Header.Set("Authorization", "Bearer "+os.Getenv("ECHO_TOKEN"))
	resp, err := http.DefaultClient.Do(req)
	if err != nil { fmt.Println("error:", err); os.Exit(1) }
	b, _ := io.ReadAll(resp.Body)
	fmt.Println(string(b))
}
`), 0o644)
	os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM scratch\nCOPY client /client\nENTRYPOINT [\"/client\"]\n"), 0o644)
	build := exec.Command("go", "build", "-o", "client", ".")
	build.Dir = dir
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+goarch)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the client: %v\n%s", err, out)
	}
	if out, err := exec.Command("docker", "build", "-q", "-t", "prfect-run-test:latest", dir).CombinedOutput(); err != nil {
		t.Fatalf("docker build: %v\n%s", err, out)
	}
	defer exec.Command("docker", "rmi", "-f", "prfect-run-test:latest").Run()

	const fake = "ghp_FAKEprfectDOCKER000000000000000000"
	c, err := parseCredential(1, SealMeta{Name: "echo", Kind: credentialKind}, []byte(`{"v":1,"secret":"`+fake+`","hosts":["httpbin.org"],"env":"ECHO_TOKEN"}`))
	if err != nil {
		t.Fatal(err)
	}
	s, err := startRunSession([]*credential{c}, time.Now().Add(5*time.Minute), false, true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	args, ok := withDockerArgs([]string{"docker", "run", "--rm", "prfect-run-test:latest", "https://httpbin.org/anything"}, s.docker)
	if !ok {
		t.Fatal("docker run not recognized")
	}
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Env = mergeEnv(os.Environ(), s.env)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "Bearer "+fake) {
		t.Fatalf("container: %v\n%s", err, out)
	}
	t.Logf("container: the secret reached httpbin; the container only had %s…", c.placeholder[:24])
}
