package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

func limited(t *testing.T, allow ...string) *credential {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"v": 2, "secret": testSecret, "hosts": []string{"api.example.test"}, "header": "Authorization: Bearer {secret}", "allow": allow})
	c, err := parseCredential(1, SealMeta{Name: "Test", Kind: credentialKind}, body)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func jsonReq(path, body string) *http.Request {
	r := httptest.NewRequest("POST", "https://api.example.test"+path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	return r
}

func TestLimitsPaths(t *testing.T) {
	for _, x := range []struct {
		rule, method, target string
		want                 bool
	}{
		{"read", "GET", "/repos/a/b", true},
		{"read", "HEAD", "/", true},
		{"read", "POST", "/repos/a/b/issues", false},
		{"read", "DELETE", "/repos/a/b", false},
		{"read", "POST", "/a/b.git/git-upload-pack", true}, // git fetch
		{"read", "POST", "/a/b.git/git-receive-pack", false},
		{"GET /repos/**", "GET", "/repos/a/b", true},
		{"GET /repos/**", "GET", "/repos", true},
		{"GET /repos/**", "GET", "/reposx", false},
		{"GET /repos/**", "GET", "/user", false},
		{"GET /repos/**", "POST", "/repos/a", false},
		{"GET /repos/**", "get", "/repos/a", false},
		{"GET,POST /repos/*/*/issues", "POST", "/repos/a/b/issues", true},
		{"GET,POST /repos/*/*/issues", "POST", "/repos/a/b/issues/", false},
		{"GET,POST /repos/*/*/issues", "POST", "/repos/a/b/c/issues", false},
		{"GET,POST /repos/*/*/issues", "POST", "/repos/a%2Fb/c/issues", false}, // three segments to some servers
		{"* /v1/**/runs", "DELETE", "/v1/a/b/runs", true},
		{"* /v1/**/runs", "DELETE", "/v1/runs", true},
		{"* /v1/**/runs", "DELETE", "/v1/a/runs/x", false},
		{"GET /v*/model-*-x", "GET", "/v1/model-big-x", true},
		{"GET /v*/model-*-x", "GET", "/v1/model-x", false},
		{"GET /Repos/**", "GET", "/repos/a", false},
		// A path that means another one upstream.
		{"GET /repos/a/**", "GET", "/repos/a/../../user", false},
		{"GET /repos/a/**", "GET", "/repos/a/%2e%2e/b", false},
		{"GET /repos/a/**", "GET", "/repos/a/..%2fb", false},
		{"GET /repos/a/**", "GET", "/repos/a/%252e%252e/b", false},
		{"GET /repos/a/**", "GET", "/repos/a/..%5cb", false},
		{"GET /repos/a/**", "GET", "/repos/a/..;x/b", false},
		{"GET /repos/a/**", "GET", "/repos/a//b", false},
		{"GET /repos/a/**", "GET", "/repos/a/b%00", false},
		{"GET /repos/a/**", "GET", "/repos/a/100%25", true},
		{"GET /repos/a/**", "GET", "/repos/a/b...c", true},
		{"GET /x/**", "GET", "/x/y?_method=DELETE", false},
		{"GET /x/**", "GET", "/x/y?a=1;b=2", false},
	} {
		r := httptest.NewRequest("GET", "https://api.example.test"+x.target, nil)
		r.Method = x.method
		if got := limited(t, x.rule).permits(r) == nil; got != x.want {
			t.Errorf("%q: %s %s = %v, want %v", x.rule, x.method, x.target, got, x.want)
		}
	}
	for _, h := range []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override", "X_HTTP_METHOD_OVERRIDE", "Upgrade"} {
		r := httptest.NewRequest("GET", "https://api.example.test/x", nil)
		r.Header.Set(h, "DELETE")
		if limited(t, "read").permits(r) == nil {
			t.Errorf("a request with %s was allowed", h)
		}
	}
	// Any of several rules will do.
	r := httptest.NewRequest("DELETE", "https://api.example.test/tmp/1", nil)
	if err := limited(t, "read", "DELETE /tmp/*").permits(r); err != nil {
		t.Error(err)
	}
}

func TestLimitsMCP(t *testing.T) {
	call := func(tool string) string {
		return `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"` + tool + `","arguments":{"name":"other","method":"x"}}}`
	}
	c := limited(t, "MCP /mcp search_*,get_issue")
	for name, x := range map[string]struct {
		path, body string
		want       bool
	}{
		"a tool":              {"/mcp", call("get_issue"), true},
		"a tool by pattern":   {"/mcp", call("search_code"), true},
		"another tool":        {"/mcp", call("delete_repo"), false},
		"a longer name":       {"/mcp", call("get_issue_and_delete"), false},
		"an escaped name":     {"/mcp", call(`get\u005fissue`), true},
		"another path":        {"/api", call("get_issue"), false},
		"initialize":          {"/mcp", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, true},
		"a notification":      {"/mcp", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, true},
		"an answer":           {"/mcp", `{"jsonrpc":"2.0","id":1,"result":{}}`, true},
		"an unknown method":   {"/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/callAll"}`, false},
		"a batch":             {"/mcp", "[" + call("get_issue") + "," + call("search_x") + "]", true},
		"one bad in a batch":  {"/mcp", "[" + call("get_issue") + "," + call("delete_repo") + "]", false},
		"an empty batch":      {"/mcp", "[]", false},
		"a repeated method":   {"/mcp", `{"id":1,"method":"tools/call","method":"ping","params":{"name":"delete_repo"}}`, false},
		"a method in caps":    {"/mcp", `{"id":1,"method":"ping","Method":"tools/call","params":{"name":"delete_repo"}}`, false},
		"only in caps":        {"/mcp", `{"id":1,"result":{},"METHOD":"tools/call","params":{"name":"delete_repo"}}`, false},
		"a repeated name":     {"/mcp", `{"id":1,"method":"tools/call","params":{"name":"delete_repo","name":"get_issue"}}`, false},
		"params in caps":      {"/mcp", `{"id":1,"method":"tools/call","params":{"name":"get_issue"},"Params":{"name":"delete_repo"}}`, false},
		"no name":             {"/mcp", `{"id":1,"method":"tools/call","params":{}}`, false},
		"no params":           {"/mcp", `{"id":1,"method":"tools/call"}`, false},
		"a name not a string": {"/mcp", `{"id":1,"method":"tools/call","params":{"name":["get_issue"]}}`, false},
		"two documents":       {"/mcp", call("get_issue") + call("delete_repo"), false},
		"not JSON":            {"/mcp", "method=tools/call", false},
		"nothing":             {"/mcp", "", false},
		"a null":              {"/mcp", "null", false},
	} {
		r := jsonReq(x.path, x.body)
		err := c.permits(r)
		if (err == nil) != x.want {
			t.Errorf("%s: %v, want allowed=%v", name, err, x.want)
		}
		if b, _ := io.ReadAll(r.Body); string(b) != x.body {
			t.Errorf("%s: the body changed to %q", name, b)
		}
	}
	for _, m := range []string{"GET", "DELETE"} { // the stream, the session's end
		if err := c.permits(httptest.NewRequest(m, "https://api.example.test/mcp", nil)); err != nil {
			t.Error(err)
		}
	}
	for k, v := range map[string]string{"Content-Encoding": "gzip", "Content-Type": "application/x-www-form-urlencoded"} {
		r := jsonReq("/mcp", call("get_issue"))
		r.Header.Set(k, v)
		if c.permits(r) == nil {
			t.Errorf("%s: %s was allowed", k, v)
		}
	}
	r := jsonReq("/mcp", call("get_issue"))
	r.Header.Set("Content-Type", "application/json; charset=utf-16")
	if c.permits(r) == nil {
		t.Error("another charset was allowed")
	}
	if c.permits(jsonReq("/mcp", `{"id":1,"method":"ping","x":"`+strings.Repeat("a", maxCheckBody)+`"}`)) == nil {
		t.Error("a body too large to check was allowed")
	}
}

func TestLimitsGraphQL(t *testing.T) {
	for q, want := range map[string]bool{
		`{ viewer { login } }`:                                 true,
		`query Q($a: String = "mutation") { x(a: $a) { y } }`:  true,
		`query { mutation subscription }`:                      true, // fields
		`fragment F on X { a } query { ...F }`:                 true,
		"# mutation { x }\n{ a }":                              true,
		`{ a(b: """ } mutation { x } """) }`:                   true,
		`mutation { deleteRepo }`:                              false,
		"\ufeffmutation { x }":                                 false,
		`query A { a } mutation B { b }`:                       false,
		`subscription { a }`:                                   false,
		"# c\rmutation { x }":                                  false,
		"# c\nmutation { x }":                                  false,
		"#\u2028 \"\"\"\nmutation { x } #\"\"\"":               false,
		`query { a(b: "\"") } mutation { x(y: "") }`:           false,
		`query { a(b: "\\") } mutation { x }`:                  false,
		`query { a(b: """ \""" """) } mutation { x }`:          false,
		`query { a(b: """a\\""") } mutation { x(y: """b""") }`: false,
		`query { a } } mutation { b`:                           false,
		`query { a(] } mutation { b }`:                         false,
		`query { a(b: "x`:                                      false,
		`query { a(b: """x`:                                    false,
		`query { a`:                                            false,
		`"\`:                                                   false,
		``:                                                     false,
	} {
		if err := graphQLQueries(q); (err == nil) != want {
			t.Errorf("%q: %v, want allowed=%v", q, err, want)
		}
	}
	for _, rule := range []string{"read", "GRAPHQL /graphql"} {
		c := limited(t, rule)
		for body, want := range map[string]bool{
			`{"query":"{ a }","variables":{"query":"mutation { x }"}}`: true,
			`[{"query":"{ a }"},{"query":"{ b }"}]`:                    true,
			`[{"query":"{ a }"},{"query":"mutation { b }"}]`:           false,
			`{"query":"mutation { x }"}`:                               false,
			`{"query":"{ a }","query":"mutation { x }"}`:               false,
			`{"query":"{ a }","Query":"mutation { x }"}`:               false,
			`{"extensions":{"persistedQuery":{"sha256Hash":"x"}}}`:     false,
			`{"query":null}`: false,
		} {
			if err := c.permits(jsonReq("/graphql", body)); (err == nil) != want {
				t.Errorf("%s: %s: %v, want allowed=%v", rule, body, err, want)
			}
		}
		if c.permits(jsonReq("/graphql?query="+url.QueryEscape("mutation { x }"), `{"query":"{ a }"}`)) == nil {
			t.Errorf("%s: a second document in the query string was allowed", rule)
		}
	}
}

func TestLimitsParse(t *testing.T) {
	for _, bad := range []string{"", "write", "GET", "get /x", "GET x", "GET /x y", "GET /a/../b", "GET /a//b", "GET /a?b=c", "GET /a%2Fb", "GET,MCP /x", "MCP /mcp", "MCP /mcp a b", "MCP search_*", "GRAPHQL /graphql x", "read /x", "GET /" + strings.Repeat("a", maxRuleLen)} {
		if _, err := parseRule(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for body, want := range map[string]string{
		`{"v":1,"secret":"s","hosts":["x.com"],"env":"K","allow":["read"]}`:                             `"v": 2`, // or an older prfect would ignore it
		`{"v":2,"secret":"s","hosts":["x.com"],"env":"K"}`:                                              "needs",
		`{"v":2,"secret":"s","hosts":["x.com"],"env":"K","allow":[]}`:                                   "needs",
		`{"v":2,"secret":"s","hosts":["x.com"],"env":"K","allow":["nope"]}`:                             "isn't an allow rule",
		`{"v":2,"secret":"catalog","hosts":["oauth2.googleapis.com"],"sign":"google","allow":["read"]}`: "google",
		`{"v":3,"secret":"s","hosts":["x.com"],"env":"K","allow":["read"]}`:                             "unknown credential version",
	} {
		if _, err := parseCredential(1, SealMeta{Name: "x", Kind: credentialKind}, []byte(body)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", body, err, want)
		}
	}
}

// A request the limits don't cover is refused before it asks anyone, and
// never reaches the service.
func TestBrokerLimits(t *testing.T) {
	r := newBrokerRig(t, func(port string) []catalogEntry {
		cat := githubCatalog(port)
		cat[0].Allow = []string{"read", "MCP /mcp get_*"}
		return cat
	})
	c := r.client("rex-01a2")
	auth := map[string]string{"Authorization": "token " + r.ph(7), "Content-Type": "application/json"}
	send := func(method, path, body string) (*http.Response, string) {
		req, _ := http.NewRequest(method, "https://api.example.test:"+r.port+path, strings.NewReader(body))
		for k, v := range auth {
			req.Header.Set(k, v)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	resp, body := send("DELETE", "/repos/a/b", "")
	if resp.StatusCode != 403 || resp.Header.Get("X-Prfect") != "not-allowed" || !strings.Contains(body, "DELETE /repos/a/b") || !strings.Contains(body, "read; MCP /mcp get_*") || r.tab.asks.Load() != 0 {
		t.Fatalf("got %d %q after %d asks", resp.StatusCode, body, r.tab.asks.Load())
	}
	resp, body = send("POST", "/mcp", `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"drop"}}`)
	var rpc struct {
		ID    int
		Error struct{ Message string }
	}
	if json.Unmarshal([]byte(body), &rpc) != nil || resp.StatusCode != 200 || rpc.ID != 7 || !strings.Contains(rpc.Error.Message, `MCP tool "drop"`) || r.tab.asks.Load() != 0 {
		t.Fatalf("an MCP client got %d %q", resp.StatusCode, body)
	}
	if resp, body = send("POST", "/mcp", `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"get_x"}}`); resp.StatusCode != 200 || !strings.Contains(body, testSecret) {
		t.Fatalf("a covered call got %d %q", resp.StatusCode, body)
	}
	if st := r.b.status(); len(st.Leases) != 1 || r.tab.asks.Load() != 1 {
		t.Fatalf("status %+v", st)
	}
}

// The sealed credential's own limits hold, whatever the catalog said.
func TestProxyEnforcesSealedLimits(t *testing.T) {
	hits := 0
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer up.Close()
	c := limited(t, "GET /ok")
	p, err := newCredProxy([]*credential{c}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	h := p.reverse("http", strings.TrimPrefix(up.URL, "http://"), []*credential{c})
	for _, x := range []struct {
		method, path string
		header       map[string]string
		code, hits   int
	}{
		{"GET", "/ok", nil, 200, 1},
		{"POST", "/ok", nil, 403, 1},
		{"GET", "/other", nil, 403, 1},
		{"GET", "/ok", map[string]string{"Connection": "Upgrade", "Upgrade": "websocket"}, 403, 1},
		{"POST", "/other", map[string]string{"Authorization": "Bearer own"}, 200, 2}, // carries no secret: not ours to limit
	} {
		r := httptest.NewRequest(x.method, "http://x"+x.path, nil)
		for k, v := range x.header {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != x.code || hits != x.hits {
			t.Errorf("%s %s %v: %d after %d requests, want %d after %d", x.method, x.path, x.header, w.Code, hits, x.code, x.hits)
		}
	}
}

// Whatever replaces a credential keeps its limits: a rotated refresh token,
// a new login.
func TestLimitsSurviveReplacement(t *testing.T) {
	allow := []string{"read", "POST /x/*"}
	want := []string{"--allow", "read", "--allow", "POST /x/*"}
	e := catalogEntry{ID: 5, Name: "test", Allow: allow, OAuth: &oauthSpec{}}
	if args := strings.Join(oauthReloginArgs(e, "https://x.test"), "\x00"); !strings.Contains(args, strings.Join(want, "\x00")) {
		t.Errorf("oauth: %q", args)
	}
	if cmd := wranglerReloginCommand(e); !strings.Contains(cmd, "--allow read --allow 'POST /x/*'") {
		t.Errorf("wrangler: %s", cmd)
	}
	if got := allowArgs(allow); !slices.Equal(got, want) {
		t.Errorf("args %q", got)
	}
	cred := rotatedOAuth(&credential{Hosts: []string{"x.test"}, Header: "Authorization: Bearer {secret}", OAuth: &oauthSpec{}, Allow: allow}, "rt")
	if !slices.Equal(cred["allow"].([]string), allow) || cred["v"] != 2 {
		t.Errorf("a rotated login lost its limits: %v", cred)
	}
}

func TestScrubsWhatWasSent(t *testing.T) {
	const access = "access+token/1"
	req := httptest.NewRequest("GET", "https://x.test/", nil)
	noteSent(req, access, "PH")
	noteSent(req, "", "PH")
	resp := &http.Response{Request: req, Header: http.Header{
		"X-Echo": {"Bearer " + access, "refresh-1"}, "Location": {"https://x.test/?t=" + url.QueryEscape(access)}, "X-Other": {"fine"}}}
	scrubHeaders(resp, []*credential{{Secret: "refresh-1", placeholder: "PH"}})
	if got := resp.Header; got["X-Echo"][0] != "Bearer PH" || got["X-Echo"][1] != "PH" || got.Get("Location") != "https://x.test/?t=PH" || got.Get("X-Other") != "fine" {
		t.Errorf("headers %v", got)
	}
}
