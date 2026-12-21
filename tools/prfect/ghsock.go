package main

// gh without the CA. gh's own config has http_unix_socket: every request it
// makes goes over that socket, as plain HTTP, https://api.github.com
// included (go-gh sends the request in the clear and leaves TLS to whoever
// listens). So a pane's gh gets a config folder of its own (GH_CONFIG_DIR),
// a copy of your config.yml whose http_unix_socket is a socket prfect
// listens on, one per pane like the SSH agent's. prfect sends each request
// on to its host over TLS, adding the credential as it would through
// HTTPS_PROXY. Nothing about HTTPS_PROXY, NO_PROXY or a certificate is
// involved, and git remotes stay as they are.
//
// The copy also keeps gh's own login (hosts.yml, the keychain) out of the
// pane: gh there uses GH_TOKEN, the session's placeholder.
//
// git doesn't use gh's transport: over HTTPS it still goes through
// HTTPS_PROXY and the CA (or over SSH, through prfect's agent).

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// ghAPIHost is the host whose credential turns gh's socket on. A test
// replaces it.
var ghAPIHost = "api.github.com"

// ghDir holds the sockets and config folders: short, like sshDir, since a
// Unix socket's path is at most 104 bytes on macOS. A test replaces it.
var ghDir = func() string { return filepath.Join(configDir(), "gh") }

// ghPaths are a key's socket and config folder.
func ghPaths(key string) (sock, cfg string) {
	h := sha256.Sum256([]byte(key))
	name := fmt.Sprintf("%x", h[:6])
	return filepath.Join(ghDir(), name+".sock"), filepath.Join(ghDir(), name)
}

// listenGH makes gh's socket and config folder for key, serving h.
func listenGH(key string, h http.Handler) (net.Listener, string, error) {
	sock, cfg := ghPaths(key)
	if err := os.MkdirAll(cfg, 0o700); err != nil {
		return nil, "", err
	}
	if err := writeGHConfig(cfg, sock); err != nil {
		return nil, "", err
	}
	os.Remove(sock)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		os.RemoveAll(cfg)
		return nil, "", err
	}
	os.Chmod(sock, 0o600)
	srv := &http.Server{Handler: h, ReadHeaderTimeout: time.Minute, ConnContext: withPeerConn, ErrorLog: log.New(io.Discard, "", 0)}
	go srv.Serve(ln)
	return ghListener{ln, srv}, cfg, nil
}

// ghListener closes its server with it: the listener, and every
// connection it accepted, so a keep-alive gh can't go on using a session
// that ended.
type ghListener struct {
	net.Listener
	srv *http.Server
}

func (l ghListener) Close() error { return l.srv.Close() }

// closeGH stops a socket listenGH made and removes its config folder.
func closeGH(ln net.Listener, cfg string) {
	os.Remove(ln.Addr().String())
	ln.Close()
	os.RemoveAll(cfg)
}

// ghSockEnv is what gh needs to use its socket.
func ghSockEnv(cfg string) []string { return []string{"GH_CONFIG_DIR=" + cfg} }

// userGHConfigDir is where your own gh keeps config.yml. A GH_CONFIG_DIR
// that's one of prfect's copies (this shell is already in a session) is
// skipped for the one it was copied from.
func userGHConfigDir() string {
	if d := os.Getenv("GH_CONFIG_DIR"); d != "" && !strings.HasPrefix(d, ghDir()+string(filepath.Separator)) {
		return d
	}
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "gh")
	}
	if runtime.GOOS == "windows" {
		if a := os.Getenv("AppData"); a != "" {
			return filepath.Join(a, "GitHub CLI")
		}
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "gh")
}

// writeGHConfig writes cfg/config.yml: your gh config (aliases, editor,
// git_protocol…), its http_unix_socket replaced by sock.
func writeGHConfig(cfg, sock string) error {
	mine, _ := os.ReadFile(filepath.Join(userGHConfigDir(), "config.yml"))
	var lines []string
	for _, line := range strings.Split(string(mine), "\n") {
		if strings.HasPrefix(line, "http_unix_socket:") {
			continue
		}
		lines = append(lines, line)
	}
	out := strings.TrimRight(strings.Join(lines, "\n"), "\n")
	if out != "" {
		out += "\n"
	}
	out += "# prfect: gh's requests go through this pane's socket, which adds the session's credentials\n"
	out += "http_unix_socket: " + strconv.Quote(sock) + "\n"
	return writeAtomic(filepath.Join(cfg, "config.yml"), []byte(out), 0o600)
}

// ghTarget is the host a request on gh's socket is for: its Host, reached
// over TLS. Not this machine's own names: the socket is gh's way to GitHub,
// not to your local services.
func ghTarget(r *http.Request) (string, error) {
	if r.Method == http.MethodConnect || r.URL.IsAbs() {
		return "", errors.New("gh's socket takes plain requests, not proxy requests")
	}
	host, _ := splitHostPort(r.Host)
	host = strings.TrimSuffix(strings.ToLower(host), ".") // localhost. is localhost
	if host == "" || net.ParseIP(host) != nil || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return "", fmt.Errorf("gh's socket doesn't go to %q", r.Host)
	}
	if _, port, err := net.SplitHostPort(r.Host); err == nil {
		return net.JoinHostPort(host, port), nil
	}
	return host, nil
}

// serveGH: a run's gh socket.
func (p *credProxy) serveGH(w http.ResponseWriter, r *http.Request) {
	host, err := ghTarget(r)
	if err != nil {
		http.Error(w, "prfect run: "+err.Error(), http.StatusBadRequest)
		return
	}
	p.reverse("https", host, p.credsFor(host)).ServeHTTP(w, r)
}

// ghHandler: a pane's gh socket, which names the pane (user) the way its
// HTTPS_PROXY user does.
func (b *broker) ghHandler(user string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, err := ghTarget(r)
		if err != nil {
			http.Error(w, "prfect: "+err.Error(), http.StatusBadRequest)
			return
		}
		if len(b.knownFor(host)) == 0 {
			b.proxy.reverse("https", host, nil).ServeHTTP(w, r)
			return
		}
		b.gated(host, host, user, false).ServeHTTP(w, r)
	})
}

// ghSock is one pane's socket.
type ghSock struct {
	ln  net.Listener
	cfg string
}

// ghEnv is block's GH_CONFIG_DIR, its socket made on first use; nothing
// when the session has no GitHub credential.
func (b *broker) ghEnv(block string) []string {
	if len(b.knownFor(ghAPIHost)) == 0 {
		return nil
	}
	cfg, err := b.ghSockFor(block)
	if err != nil {
		b.logf(false, "gh in this pane goes through HTTPS_PROXY: no socket for it (%v)", err)
		return nil
	}
	if cfg == "" {
		return nil
	}
	return ghSockEnv(cfg)
}

// ghSockFor is block's config folder, its socket made on first use ("" once
// the session is over).
func (b *broker) ghSockFor(block string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ghClosed {
		return "", nil
	}
	if s, ok := b.ghSocks[block]; ok {
		// Your config.yml may have changed since.
		return s.cfg, writeGHConfig(s.cfg, s.ln.Addr().String())
	}
	ln, cfg, err := listenGH(b.session.SessionID+"\x00"+b.pass+"\x00"+block, b.ghHandler(userForBlock(block)))
	if err != nil {
		return "", err
	}
	if b.ghSocks == nil {
		b.ghSocks = map[string]ghSock{}
	}
	b.ghSocks[block] = ghSock{ln, cfg}
	return cfg, nil
}

// closeGH ends the session's gh sockets.
func (b *broker) closeGH() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ghClosed = true
	for _, s := range b.ghSocks {
		closeGH(s.ln, s.cfg)
	}
	b.ghSocks = nil
}

// mergeNoProxy is ours, then the entries of yours it lacks: the hosts you
// already keep off a proxy stay off prfect's.
func mergeNoProxy(ours, yours string) string {
	seen := map[string]bool{}
	var out []string
	for _, e := range strings.Split(ours+","+yours, ",") {
		e = strings.TrimSpace(e)
		if e == "" || seen[strings.ToLower(e)] {
			continue
		}
		seen[strings.ToLower(e)] = true
		out = append(out, e)
	}
	return strings.Join(out, ",")
}

// yourNoProxy is this process's NO_PROXY and no_proxy, together.
func yourNoProxy() string {
	return mergeNoProxy(os.Getenv("NO_PROXY"), os.Getenv("no_proxy"))
}
