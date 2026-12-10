package main

// Approving from the prfect pane, with Touch ID.
//
// The tab dialog is safe because agents can't reach it: nothing in a Rex
// session can click in your browser. A pane is different: an agent can type
// into it (rex send). So a keypress alone never approves. The pane's
// approver key lives in the Secure Enclave and needs Touch ID for every
// signature; the tab accepts an approval only with that key's signature over
//
//	prfect rex approval v1 / the pairing id / its one-time nonce / the item /
//	the repository / how long
//
// The nonce comes with the request over the pairing's encrypted channel and
// is never shown, so a signature the agent tricks out of you can't approve
// anything else. The tab trusts the key only if you said so when you shared
// the catalog with this device ("approve from the pane with Touch ID").
//
// Denying needs no signature: an agent that denies its own request gains
// nothing.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// approverKey signs approvals: the Secure Enclave key, which asks for Touch
// ID with reason as the prompt; in the end-to-end test, a software key.
type approverKey interface {
	Public() []byte
	SignFor(msg []byte, reason string) ([]byte, error)
}

// testApprover is PRFECT_TEST_APPROVER's software key (e2e.mjs). It proves
// nothing about a finger; the tab only trusts it if you tick the box for it.
type testApprover struct{ *fileKey }

func (t testApprover) SignFor(msg []byte, _ string) ([]byte, error) { return t.Sign(msg) }

// paneChoice is a keypress in the pane, on its way to the tab.
type paneChoice struct {
	ttl  time.Duration // -1: the session; 0: deny
	what string        // for the Touch ID prompt: "GitHub for 1 hour"
	done func(error)   // Touch ID's outcome (cancelled, or sent)
}

func approverPath() string { return filepath.Join(configDir(), "rex-approver.json") }

// loadApprover returns this Mac's approver key, making it on first use: a
// Secure Enclave key that asks for Touch ID each time it signs. Without a
// Secure Enclave there is none, and approvals stay in the tab.
func loadApprover() (approverKey, error) {
	if os.Getenv("PRFECT_TEST_APPROVER") != "" {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		return testApprover{&fileKey{k}}, err
	}
	bin, err := seHelper()
	if err != nil {
		return nil, err
	}
	if b, err := os.ReadFile(approverPath()); err == nil {
		var kf keyFile
		if err := json.Unmarshal(b, &kf); err != nil || kf.Storage != "secure-enclave" {
			return nil, fmt.Errorf("%s: not an approver key", approverPath())
		}
		return &seKey{bin, kf.Pub, base64.StdEncoding.EncodeToString(kf.Key), false}, nil
	}
	r, err := runSE(bin, nil, "create", "--touchid")
	if err != nil {
		return nil, err
	}
	pub, _ := base64.StdEncoding.DecodeString(r["pub"])
	blob, _ := base64.StdEncoding.DecodeString(r["key"])
	b, _ := json.Marshal(keyFile{"secure-enclave", pub, blob})
	os.MkdirAll(configDir(), 0o700)
	if err := os.WriteFile(approverPath(), b, 0o600); err != nil {
		return nil, err
	}
	return &seKey{bin, pub, r["key"], false}, nil
}

// approvalMsg is what the approver key signs, and what the tab rebuilds
// to check it (web/app.js approvalMsg).
func approvalMsg(pairID, nonce string, item int64, repo string, ttl time.Duration) []byte {
	secs := int64(ttl / time.Second)
	if ttl < 0 {
		secs = -1
	}
	return fmt.Appendf(nil, "prfect rex approval v1\npair %s\nnonce %s\nitem %d\nrepo %s\nttl %d", pairID, nonce, item, repo, secs)
}

func newNonce() string {
	b := make([]byte, 18)
	rand.Read(b)
	return b64u(b)
}

// relayDecisions passes the pane's keypresses for one request to the tab
// until stop closes: a deny as is, an approval once Touch ID signs it.
func relayDecisions(link *tabLink, approver approverKey, decide <-chan paneChoice, stop <-chan struct{}, item int64, repo, nonce string) {
	for {
		select {
		case <-stop:
			return
		case ch := <-decide:
			m := pairMsg{Type: "decide", ID: item, Nonce: nonce}
			var err error
			if ch.ttl != 0 {
				if approver == nil {
					err = errors.New("no Touch ID key on this Mac: answer in your prfect tab")
				} else {
					var sig []byte
					msg := approvalMsg(link.c.id, nonce, item, repo, ch.ttl)
					what := ch.what
					if _, remote := approver.(*remoteApprover); !remote {
						a, _ := parseApproval(msg)
						what, _ = approvalReason(a, ch.what) // a forwarded approver words its own prompt
					}
					sig, err = approver.SignFor(msg, what)
					m.TTL, m.Sig = int64(ch.ttl/time.Second), b64u(sig)
					if ch.ttl < 0 {
						m.TTL = -1
					}
				}
			}
			if err == nil {
				err = link.send(m)
			}
			if ch.done != nil {
				ch.done(err)
			}
		}
	}
}

// paneKeys maps a key to how long it approves for (0: deny).
var paneKeys = map[byte]time.Duration{
	'f': 15 * time.Minute, '1': 15 * time.Minute,
	'h': time.Hour,
	's': -1,
	'd': 0, 'n': 0,
}

// paneKey acts on a key pressed in the prfect pane, for the request that has
// waited longest (the TUI picks one instead: tui.go). It returns false for
// keys it doesn't use.
func (b *broker) paneKey(c byte) bool {
	ttl, ok := paneKeys[c]
	if !ok {
		return false
	}
	b.mu.Lock()
	var p *pendingGrant
	for _, q := range b.pending {
		if p == nil || q.since.Before(p.since) {
			p = q
		}
	}
	b.mu.Unlock()
	if p != nil {
		b.answer(p, ttl)
	}
	return true
}

// answer sends the pane's answer for one waiting request to the tab: a
// deny as is, an approval once Touch ID signs it (relayDecisions).
func (b *broker) answer(p *pendingGrant, ttl time.Duration) {
	b.mu.Lock()
	defer b.poke()
	defer b.mu.Unlock()
	if ttl != 0 && b.session.Approver == "" {
		p.touch = "approving here needs Touch ID, which isn't set up: answer in your prfect tab"
		if p.k.isSSH() { // the tab has no say in an SSH key: it never leaves its agent
			p.touch = "approving an SSH key needs Touch ID: this Mac's, or one forwarded with prfect rex approve"
		}
		return
	}
	what := p.k.label(p.req.Repo) + " for " + describeRequester(p.req)
	ch := paneChoice{ttl: ttl, what: what, done: func(err error) {
		b.mu.Lock()
		if err != nil {
			p.touch = "not sent: " + err.Error()
		} else if ttl != 0 && p.k.isSSH() {
			p.touch = "approved with Touch ID"
		} else if ttl != 0 {
			p.touch = "approved with Touch ID; waiting for your tab"
		}
		b.mu.Unlock()
		b.poke()
	}}
	select {
	case p.decide <- ch:
		if ttl != 0 {
			p.touch = "Touch ID…"
		} else {
			p.touch = "denying…"
		}
	default:
		p.touch = "already answering it…"
	}
}

// paneHelp is the line under a waiting request: what the keys do.
func (b *broker) paneHelp() string {
	if b.session.Approver == "" {
		return "approve or deny it in your prfect tab · [d] deny here"
	}
	return "[f] 15 min  [h] 1 hour  [s] this session  with Touch ID  ·  [d] deny  ·  or answer in your prfect tab"
}
