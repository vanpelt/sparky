package main

// `prfect connect`: the sandbox's end of a sandbox broker (sandbox_broker.go).
//
// It's prfect run's local proxy (run.go) with no secrets: tools get the same
// variables, a CA made here, and placeholders. Requests to a credential's
// hosts go to the broker, which adds the secret; everything else goes direct.
//
// The key it connects with is made at start and stays in memory. The
// platform's identity token, sent over that connection, says which sandbox it
// is, and is sent again every ten minutes. So tools' variables never change.

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"
)

// replayable is the largest body kept in case the broker wants a new sign-in
// first. A larger one fails then, and the tool retries.
const replayable = 4 << 20

type connector struct {
	base  string // https://broker.example.com
	token func(ctx context.Context) (string, error)
	repo  string
	hc    *http.Client
	inner http.RoundTripper // to the broker
	open  http.RoundTripper // to everyone else

	creds []*credential // hosts and placeholders; set once, before any request

	mu   sync.Mutex
	last time.Time // the last sign-in that worked
}

func urlQuery(k, v string) string { return url.Values{k: {v}}.Encode() }

// newConnector makes the key this sandbox is known by, for as long as it runs.
func newConnector(broker, pin, repo string, token func(context.Context) (string, error)) (*connector, error) {
	broker = strings.TrimRight(broker, "/")
	u, err := url.Parse(broker)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.User != nil {
		return nil, fmt.Errorf("%q isn't a broker's address: https://host or https://host:port", broker)
	}
	p, err := selfSigned("prfect connect", 10*365*24*time.Hour)
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(p, p)
	if err != nil {
		return nil, err
	}
	conf := &tls.Config{MinVersion: tls.VersionTLS13,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cert, nil }}
	if pin != "" {
		if !pinRe.MatchString(pin) {
			return nil, errors.New("--pin looks like sha256:<64 hex digits>, as the broker prints it")
		}
		conf.InsecureSkipVerify = true // by name; the key is checked instead, below
		conf.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || subtle.ConstantTimeCompare([]byte(certPin(cs.PeerCertificates[0])), []byte(pin)) != 1 {
				return errors.New("REFUSING: the broker's certificate doesn't match --pin")
			}
			return nil
		}
	}
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	inner := &http.Transport{
		Proxy:       http.ProxyFromEnvironment, // the sandbox's own way out, read before tools get ours
		DialContext: d.DialContext, TLSClientConfig: conf, ForceAttemptHTTP2: true, DisableCompression: true,
		TLSHandshakeTimeout: 15 * time.Second, IdleConnTimeout: 5 * time.Minute,
		HTTP2: &http.HTTP2Config{SendPingTimeout: 30 * time.Second, PingTimeout: 15 * time.Second},
	}
	return &connector{base: broker, token: token, repo: repo, inner: inner,
		hc: &http.Client{Transport: inner, Timeout: 40 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

var pinRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// errRefused is an answer that asking again won't change.
type errRefused struct{ msg string }

func (e errRefused) Error() string { return e.msg }

func (c *connector) signIn(ctx context.Context) (*sandboxSession, error) {
	tok, err := c.token(ctx)
	if err != nil {
		return nil, fmt.Errorf("getting this sandbox's identity token: %w", err)
	}
	body, _ := json.Marshal(sandboxSignIn{Token: tok, Repo: c.repo})
	req, err := http.NewRequestWithContext(ctx, "POST", c.base+"/v1/session", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(b))
		if msg == "" {
			msg = "the broker answered " + resp.Status
		}
		if resp.StatusCode >= 400 && resp.StatusCode < 500 {
			return nil, errRefused{msg}
		}
		return nil, errors.New(msg)
	}
	var s sandboxSession
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("%s doesn't answer like a prfect broker: %v", c.base, err)
	}
	return &s, nil
}

// again signs in once more, for a request the broker turned away. Requests
// that find out together share one.
func (c *connector) again(ctx context.Context) error {
	asked := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.last.After(asked) {
		return nil
	}
	if _, err := c.signIn(ctx); err != nil {
		return err
	}
	c.last = time.Now()
	return nil
}

// keep signs in well before the session ends, for as long as ctx lasts.
func (c *connector) keep(ctx context.Context, every time.Duration) {
	wait, failed := every, false
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if err := c.again(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			if !failed {
				warnf("prfect connect: couldn't renew this sandbox's session, trying again: %v", err)
			}
			wait, failed = 20*time.Second, true
			continue
		}
		if failed {
			notef("prfect connect: connected again")
		}
		wait, failed = every, false
	}
}

func (c *connector) bye() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if req, err := http.NewRequestWithContext(ctx, "DELETE", c.base+"/v1/session", nil); err == nil {
		if resp, err := c.hc.Do(req); err == nil {
			resp.Body.Close()
		}
	}
}

// RoundTrip is the local proxy's upstream (credProxy.upstream).
func (c *connector) RoundTrip(r *http.Request) (*http.Response, error) {
	ours := false
	for _, cr := range c.creds {
		ours = ours || cr.matches(r.URL.Host)
	}
	if !ours || r.URL.Scheme != "https" {
		return c.open.RoundTrip(r)
	}
	var kept []byte
	replay := r.Body == nil || r.Body == http.NoBody
	if !replay && r.ContentLength > 0 && r.ContentLength <= replayable {
		b, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil {
			return nil, err
		}
		kept, replay = b, true
	}
	for try := 0; ; try++ {
		out := r.Clone(r.Context())
		b, _ := url.Parse(c.base)
		out.URL.Scheme, out.URL.Host, out.Host = "https", b.Host, b.Host
		out.URL.Path = "/r/" + r.URL.Host + "/" + strings.TrimPrefix(r.URL.Path, "/")
		out.URL.RawPath = "/r/" + r.URL.Host + "/" + strings.TrimPrefix(r.URL.EscapedPath(), "/")
		if kept != nil {
			out.Body = io.NopCloser(bytes.NewReader(kept))
		}
		resp, err := c.inner.RoundTrip(out)
		if err != nil {
			return nil, fmt.Errorf("the prfect broker: %w", err)
		}
		if resp.Header.Get(brokerHeader) != "session" || try > 0 {
			resp.Request = r
			return resp, nil
		}
		resp.Body.Close()
		if err := c.again(r.Context()); err != nil {
			return nil, fmt.Errorf("signing in to the prfect broker again: %w", err)
		}
		if !replay {
			return nil, errors.New("the prfect broker wanted this sandbox to sign in again, which it has: retry the request")
		}
	}
}

var sandboxPlaceholderRe = regexp.MustCompile(`^(?:[A-Za-z0-9_-]{0,16}prfect_placeholder_[0-9a-f]{32}|AKIAPRFECT[0-9A-F]{10})$`)

// placeholders turns the broker's list into credentials whose secret is their
// placeholder, so the local proxy only ever writes placeholders.
func (s *sandboxSession) placeholders() ([]*credential, error) {
	var out []*credential
	env := map[string]string{}
	for _, sc := range s.Credentials {
		ks, err := validCatalog([]catalogEntry{sc.Entry})
		if err != nil {
			return nil, err
		}
		if len(ks) != 1 || !sandboxPlaceholderRe.MatchString(sc.Placeholder) {
			return nil, fmt.Errorf("the broker offers %q in a form this prfect doesn't know: update it (prfect upgrade)", sc.Entry.Name)
		}
		c := ks[0].shape
		c.placeholder, c.Secret = sc.Placeholder, sc.Placeholder
		switch c.Sign {
		case signAWS:
			c.AWSAccessKeyID = sc.Placeholder
		case signJWT: // the broker mints it; here it's a header like any other
			c.Sign, c.JWT = "", nil
		}
		if c.Env != "" {
			if o := env[c.Env]; o != "" {
				warnf("prfect connect: $%s is %s's: %s, which wants it too, isn't set", c.Env, o, c.name)
				continue
			}
			env[c.Env] = c.name
		}
		out = append(out, c)
	}
	return out, nil
}

// control serves prfect want and prfect rex status in the sandbox, by passing
// them to the broker.
func (c *connector) control(sock string) (net.Listener, error) {
	ln, err := net.Listen("unix", sock)
	if err != nil {
		return nil, err
	}
	os.Chmod(sock, 0o600)
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/want", "/v1/want/where", "/v1/status":
		default:
			http.Error(w, "not in a sandbox: this session's credentials come from a prfect broker", http.StatusNotFound)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		for try := 0; ; try++ {
			req, err := http.NewRequestWithContext(r.Context(), r.Method, c.base+r.URL.RequestURI(), bytes.NewReader(body))
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			resp, err := c.inner.RoundTrip(req) // no timeout: it waits for a person
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			if resp.Header.Get(brokerHeader) == "session" && try == 0 && c.again(r.Context()) == nil {
				resp.Body.Close()
				continue
			}
			w.WriteHeader(resp.StatusCode)
			io.Copy(w, resp.Body)
			resp.Body.Close()
			return
		}
	}))
	return ln, nil
}

// identitySource is where the platform's token comes from. It's read again
// for each sign-in, since platforms replace it.
func identitySource(file, command, env, audience string) (func(context.Context) (string, error), error) {
	n := 0
	for _, s := range []string{file, command, env} {
		if s != "" {
			n++
		}
	}
	clean := func(b []byte, err error) (string, error) {
		t := strings.TrimSpace(string(b))
		if err == nil && t == "" {
			err = errors.New("it's empty")
		}
		return t, err
	}
	switch {
	case n > 1:
		return nil, errors.New("give one of --token-file, --token-command and --token-env")
	case file != "":
		return func(context.Context) (string, error) { return clean(os.ReadFile(file)) }, nil
	case command != "":
		return func(ctx context.Context) (string, error) {
			ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "sh", "-c", command)
			cmd.Env, cmd.Stderr = append(os.Environ(), "PRFECT_AUDIENCE="+audience), stderr
			return clean(cmd.Output())
		}, nil
	case env != "":
		return func(context.Context) (string, error) { return clean([]byte(os.Getenv(env)), nil) }, nil
	}
	// GitHub Actions, with `permissions: id-token: write`.
	at, bearer := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if at == "" || bearer == "" {
		return nil, errors.New("how does this sandbox get its identity token? Give --token-file or --token-command (in GitHub Actions, nothing: just `permissions: id-token: write`)")
	}
	return func(ctx context.Context) (string, error) {
		req, err := http.NewRequestWithContext(ctx, "GET", at+"&"+urlQuery("audience", audience), nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Authorization", "Bearer "+bearer)
		resp, err := identityHTTP.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		var v struct{ Value string }
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&v); err != nil || resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("GitHub answered %s", resp.Status)
		}
		return clean([]byte(v.Value), nil)
	}, nil
}

// first signs in, waiting for a broker that's starting or a vault that's
// locked. An answer that won't change ends it.
func (c *connector) first(ctx context.Context, wait time.Duration) (*sandboxSession, error) {
	until, said := time.Now().Add(wait), ""
	for {
		s, err := c.signIn(ctx)
		var no errRefused
		var bad *x509.UnknownAuthorityError
		if err == nil || errors.As(err, &no) || errors.As(err, &bad) || ctx.Err() != nil || time.Now().After(until) || strings.Contains(fmt.Sprint(err), "REFUSING") {
			return s, err
		}
		if err.Error() != said {
			said = err.Error()
			notef("%s", dimStyle.Render("prfect connect: "+said))
		}
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
		}
	}
}

func connectCommand() *cobra.Command {
	c := &cobra.Command{
		Use:   "connect [-- command]",
		Short: "Use a prfect broker's credentials in this sandbox",
		Long: `Connect a sandbox to a prfect broker (prfect broker serve), and run a command
whose requests get the credentials the broker's policy allows. The sandbox
only holds placeholders. The vault's owner is asked the first time one is used.

The sandbox proves who it is with its platform's OIDC token: a file, or a
command that prints one ($PRFECT_AUDIENCE is what it should be for). In GitHub
Actions there's nothing to give.

Without a command, it prints the variables and serves until it's stopped.
--env-file writes them to a file instead, for shells to source.`,
		Example: `prfect connect --broker https://broker.example.com --token-file /var/run/secrets/token -- claude
prfect connect --env-file /run/prfect.env`,
		GroupID: "vault",
	}
	f := c.Flags()
	broker := f.String("broker", os.Getenv("PRFECT_BROKER_URL"), "the broker's address (or $PRFECT_BROKER_URL)")
	pin := f.String("pin", os.Getenv("PRFECT_BROKER_PIN"), "the broker's certificate pin, if it uses its own (or $PRFECT_BROKER_PIN)")
	tokenFile := f.String("token-file", os.Getenv("PRFECT_TOKEN_FILE"), "file holding this sandbox's identity token (or $PRFECT_TOKEN_FILE)")
	tokenCommand := f.String("token-command", "", "command that prints it")
	tokenEnv := f.String("token-env", "", "variable holding it")
	audience := f.String("audience", "", "what the token is for (default: the broker's address)")
	repo := f.String("repo", "", "the GitHub repository, owner/name (default: this folder's)")
	envFile := f.String("env-file", "", "write the variables here, and serve until stopped")
	docker := f.Bool("docker", false, "also let containers use it: adds what `docker run` needs")
	wait := f.Duration("wait", 5*time.Minute, "how long to wait for the broker, and for the vault to be unlocked")
	c.Run = func(_ *cobra.Command, args []string) {
		if *broker == "" {
			log.Fatal("which broker? Give --broker https://… or set $PRFECT_BROKER_URL")
		}
		if *envFile != "" && len(args) > 0 {
			log.Fatal("--env-file serves until stopped, so it takes no command")
		}
		if *repo == "" {
			if wd, err := os.Getwd(); err == nil {
				*repo = repoOfDir(wd)
			}
		}
		if *audience == "" {
			*audience = strings.TrimRight(*broker, "/")
		}
		token, err := identitySource(*tokenFile, *tokenCommand, *tokenEnv, *audience)
		if err != nil {
			log.Fatal(err)
		}
		cn, err := newConnector(*broker, *pin, *repo, token)
		if err != nil {
			log.Fatal(err)
		}
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		sig := make(chan os.Signal, 2)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
		early := make(chan struct{})
		go func() {
			select {
			case <-sig:
				os.Exit(130)
			case <-early:
			}
		}()
		s, err := cn.first(ctx, *wait)
		close(early)
		if err != nil {
			log.Fatal(err)
		}
		for _, a := range s.Absent {
			warnf("prfect connect: the policy names %q, but the broker can't offer it", a)
		}
		creds, err := s.placeholders()
		if err != nil {
			log.Fatal(err)
		}
		if len(creds) == 0 {
			log.Fatal("the broker has no credentials for this sandbox")
		}
		rs, err := cn.start(creds, *docker)
		if err != nil {
			log.Fatal(err)
		}
		end := func() { stop(); rs.close(); cn.bye() }
		for _, cr := range creds {
			how := "as a header"
			if cr.Env != "" {
				how = "as $" + cr.Env
			}
			notef("%s %s for %s %s", okStyle.Render("✓"), boldStyle.Render(cr.name), strings.Join(cr.Hosts, ", "), dimStyle.Render(how))
		}
		notef("%s", dimStyle.Render("this is sandbox "+s.Sandbox+"; the vault's owner is asked when one is first used"))
		go cn.keep(ctx, time.Duration(s.ExpiresIn)*time.Second*2/3)

		if len(args) == 0 {
			var b strings.Builder
			for _, kv := range rs.env {
				k, v, _ := strings.Cut(kv, "=")
				fmt.Fprintf(&b, "export %s=%s\n", k, shellQuote(v))
			}
			if *envFile == "" {
				fmt.Print(b.String())
			} else if err := writeAtomic(*envFile, []byte(b.String()), 0o600); err != nil {
				end()
				log.Fatal(err)
			} else {
				notef("Wrote %s. Serving until stopped.", *envFile)
			}
			<-sig
			if *envFile != "" {
				os.Remove(*envFile)
			}
			end()
			return
		}
		if *docker {
			if a, ok := withDockerArgs(args, rs.docker); ok {
				args = a
			}
		}
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		cmd.Env = mergeEnv(os.Environ(), rs.env)
		if err := cmd.Start(); err != nil {
			end()
			log.Fatal(err)
		}
		go func() {
			for v := range sig {
				cmd.Process.Signal(v)
			}
		}()
		err = cmd.Wait()
		end()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			os.Exit(max(exit.ExitCode(), 1))
		} else if err != nil {
			log.Fatal(err)
		}
	}
	return c
}

// dirListener removes the folder made for its socket when it closes.
type dirListener struct {
	net.Listener
	dir string
}

func (l dirListener) Close() error {
	err := l.Listener.Close()
	os.Remove(l.dir)
	return err
}

// start runs the local proxy for tools, with the broker behind it.
func (c *connector) start(creds []*credential, docker bool) (*runSession, error) {
	rs, err := startRunSession(creds, time.Time{}, false, docker)
	if err != nil {
		return nil, err
	}
	c.creds, c.open = creds, rs.proxy.upstream
	rs.proxy.upstream = c
	sock := filepath.Join(rs.dir, "want.sock")
	short := ""
	if len(sock) > 100 { // a socket's path is limited (104 bytes on a Mac)
		if short, err = os.MkdirTemp("/tmp", "prfect-"); err != nil { // 0700, like rs.dir
			rs.close()
			return nil, err
		}
		sock = filepath.Join(short, "want.sock")
	}
	ln, err := c.control(sock)
	if err != nil {
		rs.close()
		if short != "" {
			os.Remove(short)
		}
		return nil, err
	}
	if short != "" {
		ln = dirListener{ln, short}
	}
	rs.lns = append(rs.lns, ln)
	rs.env = append(rs.env, "PRFECT_BROKER="+sock)
	return rs, nil
}
