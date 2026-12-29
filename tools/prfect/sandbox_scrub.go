package main

// A service that echoes a request back would hand its secret to the sandbox
// that made it. So the sandbox broker takes whatever it added to a request
// back out of the response: headers and body. Each secret is replaced by as
// many characters, so lengths and ranges stay true.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

type scrubKey struct{}

// scrubFrom is the request as the sandbox sent it: what goes upstream that
// isn't in here is prfect's.
type scrubFrom struct {
	header       http.Header
	query        url.Values
	placeholders []string
}

func withScrub(r *http.Request, placeholders []string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), scrubKey{}, &scrubFrom{r.Header.Clone(), r.URL.Query(), placeholders}))
}

// secrets lists what was added to out, in the forms an echo might take.
func (f *scrubFrom) secrets(out *http.Request) [][]byte {
	seen := map[string]bool{}
	add := func(v string) {
		if len(v) < 8 { // too short to be a secret, and would mangle responses
			return
		}
		seen[v] = true
		seen[url.QueryEscape(v)] = true
		seen[url.PathEscape(v)] = true
		if j, err := json.Marshal(v); err == nil {
			seen[string(j[1:len(j)-1])] = true
		}
	}
	plain := func(v string) {
		for _, w := range strings.Fields(v) {
			add(w)
		}
	}
	// changed finds the secret inside v, given the values it came from.
	changed := func(v string, was []string) {
		if slices.Contains(was, v) {
			return
		}
		for _, w := range was {
			for _, ph := range f.placeholders {
				if pre, post, ok := strings.Cut(w, ph); ok && len(v) > len(pre)+len(post) && strings.HasPrefix(v, pre) && strings.HasSuffix(v, post) {
					add(v[len(pre) : len(v)-len(post)])
				}
			}
		}
		if strings.HasPrefix(v, "AWS4-") {
			return // a signature: the key itself never goes out
		}
		plain(v)
		if u, pw, ok := parseBasic(v); ok {
			sent := false // the sandbox's own user name isn't ours to hide
			for _, w := range was {
				wu, _, _ := parseBasic(w)
				sent = sent || wu == u
			}
			if !sent {
				add(u)
			}
			add(pw)
			add(base64.StdEncoding.EncodeToString([]byte(pw)))
		}
	}
	for k, vs := range out.Header {
		switch k {
		case "X-Amz-Date", "X-Amz-Content-Sha256", "User-Agent", "Accept-Encoding":
			continue
		}
		for _, v := range vs {
			changed(v, f.header[k])
		}
	}
	for k, vs := range out.URL.Query() {
		for _, v := range vs {
			changed(v, f.query[k])
		}
	}
	list := make([][]byte, 0, len(seen))
	for v := range seen {
		list = append(list, []byte(v))
	}
	slices.SortFunc(list, func(a, b []byte) int { return len(b) - len(a) }) // longest first
	return list
}

func scrubFiller(n int) []byte {
	b := bytes.Repeat([]byte("x"), n)
	copy(b, "prfect_removed_")
	return b
}

func scrubBytes(b []byte, secrets [][]byte) {
	for _, s := range secrets {
		for at := 0; ; {
			i := bytes.Index(b[at:], s)
			if i < 0 {
				break
			}
			copy(b[at+i:], scrubFiller(len(s)))
			at += i + len(s)
		}
	}
}

type scrubTransport struct{ http.RoundTripper }

func (t scrubTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	f, _ := r.Context().Value(scrubKey{}).(*scrubFrom)
	if f == nil {
		return t.RoundTripper.RoundTrip(r)
	}
	secrets := f.secrets(r)
	if len(secrets) == 0 {
		return t.RoundTripper.RoundTrip(r)
	}
	// A compressed echo couldn't be read. Without this header the transport
	// asks for gzip itself, and hands over the plain body. A signed request
	// keeps its headers: its signature may cover this one.
	if r.Header.Get("X-Amz-Date") == "" && r.Header.Get("Accept-Encoding") != "" {
		r = r.Clone(r.Context())
		r.Header.Del("Accept-Encoding")
	}
	resp, err := t.RoundTripper.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	for _, vs := range resp.Header {
		for i, v := range vs {
			b := []byte(v)
			scrubBytes(b, secrets)
			vs[i] = string(b)
		}
	}
	if resp.StatusCode != http.StatusSwitchingProtocols && resp.Body != nil && resp.Body != http.NoBody {
		resp.Body = &scrubReader{src: resp.Body, secrets: secrets}
	}
	return resp, nil
}

// scrubReader streams src with the secrets replaced. It holds back only
// bytes that may be the start of one, so events still arrive as they're sent.
type scrubReader struct {
	src     io.ReadCloser
	secrets [][]byte
	buf     []byte // scrubbed as far as possible; the first ready bytes can go out
	ready   int
	err     error
}

func (s *scrubReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for s.ready == 0 {
		if s.err != nil {
			return 0, s.err
		}
		chunk := make([]byte, 32<<10)
		n, err := s.src.Read(chunk)
		s.buf, s.err = append(s.buf, chunk[:n]...), err
		scrubBytes(s.buf, s.secrets)
		s.ready = len(s.buf)
		if err == nil {
			s.ready -= s.partial()
		}
	}
	n := copy(p, s.buf[:s.ready])
	s.buf, s.ready = s.buf[n:], s.ready-n
	return n, nil
}

// partial is how many bytes at the end of buf may begin a secret.
func (s *scrubReader) partial() int {
	most := 0
	for _, sec := range s.secrets {
		for n := min(len(sec)-1, len(s.buf)); n > most; n-- {
			if bytes.HasPrefix(sec, s.buf[len(s.buf)-n:]) {
				most = n
				break
			}
		}
	}
	return most
}

func (s *scrubReader) Close() error { return s.src.Close() }
