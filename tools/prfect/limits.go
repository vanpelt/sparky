package main

// A credential's limits: which requests may carry it, beyond which hosts.
// See docs/LIMITS.md.
//
//	"allow": ["read"]                         look, don't change
//	"allow": ["GET /repos/**", "POST /repos/*/*/issues"]
//	"allow": ["MCP /mcp search_*,get_issue"]  an MCP server's tools, by name
//	"allow": ["GRAPHQL /graphql"]             GraphQL queries, never a mutation
//
// A request that would carry the secret must match a rule, or it's refused
// and never sent. The check is made twice: by the session broker before it
// asks you (a request that can't be sent isn't worth a question), from the
// catalog; and by the proxy as it adds the secret, from the sealed
// credential itself, which is the one that counts.
//
// Anything a rule can't be sure about is refused: a path the service might
// read differently, a header that changes the method, a body that doesn't
// parse. A credential with limits is version 2, which a prfect from before
// limits refuses, instead of lending it without them.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	maxRules     = 64
	maxRuleLen   = 512
	maxCheckBody = 8 << 20 // an MCP or GraphQL request larger than this isn't checked: it's refused
)

const (
	ruleHTTP = iota
	ruleRead
	ruleMCP
	ruleGraphQL
)

// rule is one parsed entry of "allow".
type rule struct {
	kind    int
	methods []string // ruleHTTP; nil: any
	path    []string // the pattern's segments; nil for "read"
	tools   []string // ruleMCP
}

var (
	// web/app.js checkRule has the same three.
	ruleMethods = regexp.MustCompile(`^(\*|[A-Z]+(,[A-Z]+)*)$`)
	rulePath    = regexp.MustCompile(`^/[A-Za-z0-9._~!$&'()+,;=:@/*-]*$`)
	ruleTools   = regexp.MustCompile(`^[A-Za-z0-9_./*-]+(,[A-Za-z0-9_./*-]+)*$`)
)

func parseRule(s string) (rule, error) {
	if len(s) > maxRuleLen {
		return rule{}, errors.New("an allow rule is too long")
	}
	f := strings.Fields(s)
	if len(f) == 1 && f[0] == "read" {
		return rule{kind: ruleRead}, nil
	}
	bad := fmt.Errorf(`%q isn't an allow rule: use "read", "GET,HEAD /path/**", "MCP /mcp tool_a,tool_b" or "GRAPHQL /graphql"`, s)
	if len(f) < 2 || !ruleMethods.MatchString(f[0]) || !rulePath.MatchString(f[1]) || hasDotSegment(f[1]) || strings.Contains(f[1], "//") {
		return rule{}, bad
	}
	r := rule{path: segments(f[1])}
	switch f[0] {
	case "MCP":
		if len(f) != 3 || !ruleTools.MatchString(f[2]) {
			return rule{}, bad
		}
		r.kind, r.tools = ruleMCP, strings.Split(f[2], ",")
	case "GRAPHQL":
		if len(f) != 2 {
			return rule{}, bad
		}
		r.kind = ruleGraphQL
	default:
		if len(f) != 2 {
			return rule{}, bad
		}
		if f[0] != "*" {
			r.methods = strings.Split(f[0], ",")
			if slices.Contains(r.methods, "MCP") || slices.Contains(r.methods, "GRAPHQL") {
				return rule{}, bad
			}
		}
	}
	return r, nil
}

// parseLimits checks c.Allow and its version, and keeps the parsed rules.
func parseLimits(c *credential) error {
	switch {
	case c.V == 1 && c.Allow == nil:
		return nil
	case c.V == 1:
		return errors.New(`"allow" needs "v": 2, so a prfect that doesn't know limits refuses the credential`)
	case len(c.Allow) == 0:
		return errors.New(`a version 2 credential needs "allow"`)
	case len(c.Allow) > maxRules:
		return fmt.Errorf("at most %d allow rules", maxRules)
	case c.Sign == signGoogle:
		return errors.New("a google credential can't have limits: commands get its access tokens themselves, so prfect doesn't see their requests")
	}
	c.rules = nil
	for _, s := range c.Allow {
		r, err := parseRule(s)
		if err != nil {
			return err
		}
		c.rules = append(c.rules, r)
	}
	return nil
}

// credentialVersion is what a credential with these limits is sealed as.
func credentialVersion(allow []string) int {
	if len(allow) > 0 {
		return 2
	}
	return 1
}

// setAllow adds limits to a credential about to be sealed.
func setAllow(cred map[string]any, allow []string) {
	if len(allow) > 0 {
		cred["allow"], cred["v"] = allow, credentialVersion(allow)
	}
}

// limitsNote is the limits in a status line, or nothing.
func limitsNote(allow []string) string {
	if len(allow) == 0 {
		return ""
	}
	return " · only " + strings.Join(allow, "; ")
}

// errNotAllowed: the credential's limits don't cover the request.
type errNotAllowed struct {
	cred  string
	what  string // the request, or the part of it no rule covers
	allow []string
	rpcID json.RawMessage // an MCP call's id: the refusal answers it
}

func (e *errNotAllowed) Error() string {
	return fmt.Sprintf("%s isn't lent for %s (its limits: %s)", e.cred, e.what, strings.Join(e.allow, "; "))
}

// writeNotAllowed refuses in words an agent can act on. An MCP client gets
// a JSON-RPC error, so one refused tool doesn't look like a dead server.
func writeNotAllowed(w http.ResponseWriter, e *errNotAllowed) {
	msg := fmt.Sprintf("prfect: the credential %q isn't lent for %s, so the request wasn't sent.\n"+
		"Its owner limited it to: %s\n"+
		"Don't retry or look for another way in. If you need this, tell the user: they can change the credential's limits in prfect.\n",
		e.cred, e.what, strings.Join(e.allow, "; "))
	w.Header().Set("X-Prfect", "not-allowed")
	if e.rpcID != nil {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": e.rpcID, "error": map[string]any{"code": -32001, "message": strings.TrimSpace(msg)}})
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	io.WriteString(w, msg)
}

// permits says whether c's limits cover r, which would carry its secret. It
// may read r's body; r is left as it was.
func (c *credential) permits(r *http.Request) error {
	if len(c.rules) == 0 {
		return nil
	}
	no := func(format string, a ...any) error {
		return &errNotAllowed{cred: c.name, what: fmt.Sprintf(format, a...), allow: c.Allow}
	}
	path := r.URL.Path
	if path == "" {
		path = "/"
	}
	// What a service might read differently than the rules do.
	for h := range r.Header { // CGI and its heirs read "_" and "-" as one
		switch strings.ToLower(strings.ReplaceAll(h, "_", "-")) {
		case "x-http-method-override", "x-http-method", "x-method-override":
			return no("a request with %s, which can change its method", h)
		}
	}
	if q, err := url.ParseQuery(r.URL.RawQuery); err != nil {
		return no("a query string that doesn't parse")
	} else if q.Has("_method") {
		return no("a request with _method, which can change its method")
	}
	if ambiguousPath(path) {
		return no("the path %q, which could mean another one", clip(path))
	}
	if r.Header.Get("Upgrade") != "" {
		return no("a WebSocket or other upgraded connection: prfect can't check what's sent over it")
	}

	segs := segments(path)
	what := r.Method + " " + clip(path)
	var body []byte
	var bodyErr error
	read := false
	load := func() ([]byte, error) { // once, and only if a rule needs it
		if !read {
			read = true
			body, bodyErr = peekJSON(r)
		}
		return body, bodyErr
	}
	var rpcID json.RawMessage
	for _, u := range c.rules {
		if u.path != nil && !matchPath(u.path, segs) {
			continue
		}
		switch u.kind {
		case ruleHTTP:
			if u.methods == nil || slices.Contains(u.methods, r.Method) {
				return nil
			}
		case ruleRead:
			switch {
			case r.Method == http.MethodGet, r.Method == http.MethodHead, r.Method == http.MethodOptions:
				return nil
			case r.Method == http.MethodPost && segs[len(segs)-1] == "git-upload-pack": // git fetch and clone
				return nil
			case r.Method == http.MethodPost && segs[len(segs)-1] == "graphql":
				b, err := load()
				if err == nil {
					err = graphQLRead(r, b)
				}
				if err == nil {
					return nil
				}
				what = fmt.Sprintf("%s %s: %v", r.Method, clip(path), err)
			}
		case ruleGraphQL:
			if r.Method != http.MethodPost {
				continue
			}
			b, err := load()
			if err == nil {
				err = graphQLRead(r, b)
			}
			if err == nil {
				return nil
			}
			what = fmt.Sprintf("%s %s: %v", r.Method, clip(path), err)
		case ruleMCP:
			switch r.Method {
			case http.MethodGet, http.MethodDelete: // the server's event stream; the end of the session
				return nil
			case http.MethodPost:
				b, err := load()
				if err == nil {
					var id json.RawMessage
					// Several MCP rules for a path each stand alone: a batch
					// needs one that covers all of it.
					if id, err = mcpAllowed(b, u.tools); err != nil && id != nil {
						rpcID = id
					}
				}
				if err == nil {
					return nil
				}
				what = err.Error()
			}
		}
	}
	return &errNotAllowed{cred: c.name, what: what, allow: c.Allow, rpcID: rpcID}
}

func clip(s string) string { return trimTo(s, 100) }

// ---- paths ----

// segments splits "/a/b" into a, b. A trailing slash is an empty last one.
func segments(p string) []string { return strings.Split(strings.TrimPrefix(p, "/"), "/") }

// matchPath: "*" stands for any run of characters inside a segment, and a
// "**" segment for any number of segments, or none.
func matchPath(pat, segs []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			for len(pat) > 0 && pat[0] == "**" {
				pat = pat[1:]
			}
			if len(pat) == 0 {
				return true
			}
			for i := range segs {
				if matchPath(pat, segs[i:]) {
					return true
				}
			}
			return false
		}
		if len(segs) == 0 || !glob(pat[0], segs[0]) {
			return false
		}
		pat, segs = pat[1:], segs[1:]
	}
	return len(segs) == 0
}

// glob matches s against pat, where "*" is any run of characters.
func glob(pat, s string) bool {
	parts := strings.Split(pat, "*")
	if len(parts) == 1 {
		return pat == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(s, p)
		if i < 0 {
			return false
		}
		s = s[i+len(p):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}

func hasDotSegment(p string) bool {
	return slices.ContainsFunc(strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }), func(s string) bool {
		s, _, _ = strings.Cut(s, ";") // "..;x" is ".." to some Java servers
		return s == "." || s == ".."
	})
}

// ambiguousPath: a decoded path a service could resolve to another one: dot
// segments, however many times they're encoded, "//", "\" or controls.
func ambiguousPath(p string) bool {
	for range 4 {
		if hasDotSegment(p) || strings.Contains(p, "//") || strings.ContainsFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f || r == '\\' }) {
			return true
		}
		u, err := url.PathUnescape(p)
		if err != nil || u == p {
			return false // a bare "%" is only a character
		}
		p = u
	}
	return true
}

// ---- bodies ----

// peekJSON reads r's JSON body and puts it back.
func peekJSON(r *http.Request) ([]byte, error) {
	ct, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if cs := params["charset"]; err != nil || len(r.Header.Values("Content-Type")) != 1 || ct != "application/json" || cs != "" && !strings.EqualFold(cs, "utf-8") {
		return nil, errors.New("its body isn't application/json, so prfect can't check it")
	}
	if ce := r.Header.Get("Content-Encoding"); ce != "" && !strings.EqualFold(ce, "identity") {
		return nil, errors.New("its body is compressed, so prfect can't check it")
	}
	if r.Body == nil || r.Body == http.NoBody {
		return nil, errors.New("it has no body")
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, maxCheckBody+1))
	if err != nil {
		return nil, fmt.Errorf("its body couldn't be read: %v", err)
	}
	if len(b) > maxCheckBody {
		return nil, fmt.Errorf("its body is over %d MB, too large to check", maxCheckBody>>20)
	}
	r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(b))
	r.ContentLength, r.TransferEncoding = int64(len(b)), nil
	return b, nil
}

var errAmbiguousJSON = errors.New("its body isn't plain JSON, so prfect can't check it")

// jsonObjects parses a JSON object, or an array of them (a batch), refusing
// what two parsers could read differently: a repeated key, or one that
// differs only in case.
func jsonObjects(b []byte) (objs []map[string]json.RawMessage, batch bool, err error) {
	if !utf8.Valid(b) || !json.Valid(b) {
		return nil, false, errAmbiguousJSON
	}
	b = bytes.TrimSpace(b)
	if b[0] == '[' {
		var raws []json.RawMessage
		if json.Unmarshal(b, &raws) != nil || len(raws) == 0 {
			return nil, true, errAmbiguousJSON
		}
		for _, raw := range raws {
			o, err := jsonObject(raw)
			if err != nil {
				return nil, true, err
			}
			objs = append(objs, o)
		}
		return objs, true, nil
	}
	o, err := jsonObject(b)
	return []map[string]json.RawMessage{o}, false, err
}

func jsonObject(b []byte) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, errAmbiguousJSON
	}
	out, seen := map[string]json.RawMessage{}, map[string]bool{}
	for d.More() {
		t, err := d.Token()
		k, ok := t.(string)
		var v json.RawMessage
		if err != nil || !ok || d.Decode(&v) != nil {
			return nil, errAmbiguousJSON
		}
		// Folded the way encoding/json and its like match names: "K" is also
		// the Kelvin sign, "s" the long s.
		f := strings.ToLower(strings.ToUpper(k))
		if seen[f] {
			return nil, errAmbiguousJSON
		}
		seen[f] = true
		out[k] = v
	}
	return out, nil
}

// misnamed: o has name in another case, which some parsers accept.
func misnamed(o map[string]json.RawMessage, name string) bool {
	for k := range o {
		if k != name && strings.EqualFold(k, name) {
			return true
		}
	}
	return false
}

// field is o's string field, and whether it's there.
func field(o map[string]json.RawMessage, name string) (s string, ok bool, err error) {
	if misnamed(o, name) {
		return "", false, errAmbiguousJSON
	}
	raw, ok := o[name]
	if !ok {
		return "", false, nil
	}
	if json.Unmarshal(raw, &s) != nil || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return "", true, errAmbiguousJSON
	}
	return s, true, nil
}

// ---- MCP (Streamable HTTP) ----

// mcpMethods are what an MCP client sends besides tools/call: none runs a
// tool. Others are refused until they're known.
var mcpMethods = map[string]bool{
	"initialize": true, "ping": true, "tools/list": true,
	"resources/list": true, "resources/templates/list": true, "resources/read": true, "resources/subscribe": true, "resources/unsubscribe": true,
	"prompts/list": true, "prompts/get": true, "completion/complete": true, "logging/setLevel": true,
}

// mcpAllowed checks every message in an MCP request. On a refusal, id is
// the call's id if it was a single one.
func mcpAllowed(b []byte, tools []string) (id json.RawMessage, err error) {
	objs, batch, err := jsonObjects(b)
	if err != nil {
		return nil, err
	}
	for _, o := range objs {
		if !batch {
			id = o["id"]
		}
		m, ok, err := field(o, "method")
		if err != nil {
			return id, err
		}
		if !ok { // an answer to something the server asked
			if o["result"] == nil && o["error"] == nil {
				return id, errAmbiguousJSON
			}
			continue
		}
		if m != "tools/call" {
			if mcpMethods[m] || strings.HasPrefix(m, "notifications/") {
				continue
			}
			return id, fmt.Errorf("the MCP method %q", clip(m))
		}
		if misnamed(o, "params") {
			return id, errAmbiguousJSON
		}
		params, err := jsonObject(o["params"])
		if err != nil {
			return id, err
		}
		name, ok, err := field(params, "name")
		if err != nil || !ok {
			return id, errAmbiguousJSON
		}
		if !slices.ContainsFunc(tools, func(t string) bool { return glob(t, name) }) {
			return id, fmt.Errorf("the MCP tool %q", clip(name))
		}
	}
	return id, nil
}

// ---- GraphQL ----

// graphQLRead returns nil if a GraphQL request only queries.
func graphQLRead(r *http.Request, b []byte) error {
	if r.URL.RawQuery != "" { // some servers take the document from there first
		return errors.New("a GraphQL request with a query string, which prfect doesn't check")
	}
	objs, _, err := jsonObjects(b)
	if err != nil {
		return err
	}
	for _, o := range objs {
		q, ok, err := field(o, "query")
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("a GraphQL request without its query's text, so prfect can't tell what it does")
		}
		if err := graphQLQueries(q); err != nil {
			return err
		}
	}
	return nil
}

var errGraphQL = errors.New("a GraphQL document prfect can't read")

// graphQLQueries returns nil if every operation in a document is a query.
// It reads only as much of the grammar as that takes: strings, comments and
// brackets, so it knows which names are at the top level. An operation
// that's merely named "mutation" is refused too.
func graphQLQueries(q string) error {
	var open []byte
	found := false
	for i := 0; i < len(q); {
		switch c := q[i]; {
		case c == '#':
			for i < len(q) && q[i] != '\n' && q[i] != '\r' {
				i++
			}
		case strings.HasPrefix(q[i:], `"""`):
			i += 3
			for !strings.HasPrefix(q[i:], `"""`) {
				if i >= len(q) {
					return errGraphQL
				}
				if strings.HasPrefix(q[i:], `\"""`) {
					i += 3
				}
				i++
			}
			i += 3
		case c == '"':
			for i++; ; i++ {
				if i >= len(q) || q[i] == '\n' || q[i] == '\r' {
					return errGraphQL
				}
				if q[i] == '\\' {
					i++
				} else if q[i] == '"' {
					break
				}
			}
			i++
		case c == '{' || c == '(' || c == '[':
			if c == '{' && len(open) == 0 {
				found = true
			}
			open = append(open, c)
			i++
		case c == '}' || c == ')' || c == ']':
			want := map[byte]byte{'}': '{', ')': '(', ']': '['}[c]
			if len(open) == 0 || open[len(open)-1] != want {
				return errGraphQL
			}
			open = open[:len(open)-1]
			i++
		case c == '_' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z':
			j := i
			for j < len(q) && (q[j] == '_' || 'a' <= q[j] && q[j] <= 'z' || 'A' <= q[j] && q[j] <= 'Z' || '0' <= q[j] && q[j] <= '9') {
				j++
			}
			if n := q[i:j]; len(open) == 0 && (n == "mutation" || n == "subscription") {
				return fmt.Errorf("a GraphQL %s", n)
			}
			i = j
		case c >= 0x80 && !strings.HasPrefix(q[i:], "\ufeff"): // outside strings and comments, nothing in GraphQL is
			return errGraphQL
		default:
			i++
		}
	}
	if len(open) > 0 || !found {
		return errGraphQL
	}
	return nil
}
