package main

import (
	"bytes"
	"errors"
	"fmt"
	"time"
)

// Post-quantum uploads: `prfect upload` seals to the account's suite-3
// (X-Wing) key, never to its P-256 identity key. See docs/POST-QUANTUM.md.
//
// The ingest CLI pins the account's default key, and the server could list
// any suite-3 key it likes, so the CLI must not take /api/pubkey's word for
// it. P-256 ECDH keys can't sign, so the default key can't vouch for the
// suite-3 key in a statement anyone could check offline. Instead:
//
//   - A trusted device asks the vault tab over the pairing channel (pair.go),
//     whose handshake already proves the other end holds the pinned account
//     private key. The tab answers with the suite-3 public key from its
//     keyring, which it decrypted with the master key and checked against
//     the seed, so the server can't substitute one. The CLI pins it
//     (deviceConfig.PQPub) and only asks again if the server's listing
//     changes. It refuses if the tab and the server disagree.
//   - Token ingest has no channel to the tab, so its first upload needs
//     --pq-pin with the fingerprint the vault shows under Post-quantum boxes
//     (and in the token's command line). It is pinned after that (pins.json,
//     "<server>#<user>#3"). Trust on first use isn't offered for this key.

var errPQOff = errors.New("this account has no post-quantum key yet: unlock your vault with your passkey once (that makes it), then try again")

// listedKey is the active key of suite in /api/pubkey's keys, or nil.
func listedKey(keys []pubKeyEntry, suite byte) []byte {
	for _, k := range keys {
		if k.Suite == suite {
			if raw, err := unb64u(k.Pub); err == nil {
				return raw
			}
		}
	}
	return nil
}

type pubKeyEntry struct {
	KID   int64  `json:"kid"`
	Suite byte   `json:"suite"`
	Pub   string `json:"pub"`
}

// pqKeyForDevice returns the suite-3 key a trusted device may seal to. listed
// is what the server says; ask fetches the key from the tab over the pairing
// channel. It updates dev.PQPub (the caller saves it) and reports whether it did.
func pqKeyForDevice(dev *deviceConfig, listed []byte, ask func() ([]byte, error)) ([]byte, bool, error) {
	if listed == nil {
		return nil, false, errPQOff
	}
	if pinned, err := unb64u(dev.PQPub); err == nil && dev.PQPub != "" && bytes.Equal(pinned, listed) {
		return listed, false, nil
	}
	fromTab, err := ask()
	if err != nil {
		return nil, false, fmt.Errorf("couldn't confirm the post-quantum key with your vault tab: %w", err)
	}
	if !bytes.Equal(fromTab, listed) {
		return nil, false, fmt.Errorf("REFUSING: the server lists post-quantum key %s, but your vault holds %s", fingerprint(listed), fingerprint(fromTab))
	}
	dev.PQPub = b64u(fromTab)
	return fromTab, true, nil
}

// pqKeyForToken returns the suite-3 key token ingest may seal to: one whose
// fingerprint the user gave with --pq-pin, now or on an earlier run (pins).
// It records a new pin in pins (the caller saves it) and reports whether it did.
func pqKeyForToken(pins map[string]string, pinKey, pinFlag string, listed []byte) ([]byte, bool, error) {
	if listed == nil {
		return nil, false, errPQOff
	}
	fp := fingerprint(listed)
	switch pinned := pins[pinKey]; {
	case pinFlag != "" && pinFlag != fp:
		return nil, false, fmt.Errorf("REFUSING: post-quantum key %s does not match --pq-pin %s", fp, pinFlag)
	case pinned != "" && pinned != fp:
		return nil, false, fmt.Errorf("REFUSING: post-quantum key changed! pinned %s, server now says %s\n(delete it from %s if you changed it on purpose)", pinned, fp, pinPath())
	case pinned != "":
		return listed, false, nil
	case pinFlag == "":
		return nil, false, errors.New("a token upload needs --pq-pin <fingerprint> the first time: copy it from Post-quantum boxes in your vault, or from the token's command line there (the server alone can't be trusted to name the key)")
	}
	pins[pinKey] = fp
	return listed, true, nil
}

// pqKey asks the tab for the account's suite-3 public key (see the top of this file).
func (s *tabLink) pqKey() ([]byte, error) {
	if err := s.send(pairMsg{Type: "pqkey"}); err != nil {
		return nil, err
	}
	w, err := s.c.next(time.Now().Add(5 * time.Minute))
	if err != nil {
		return nil, err
	}
	var reply pairMsg
	if err := s.in.open(w, &reply); err != nil {
		return nil, err
	}
	switch {
	case reply.Type == "deny":
		return nil, errors.New(reply.Reason)
	case reply.Type != "pqkey" || reply.Suite != pqSuite:
		return nil, fmt.Errorf("unexpected reply %q", reply.Type)
	}
	pub, err := unb64u(reply.Pub)
	if err != nil {
		return nil, err
	}
	if _, err := boxSuites[pqSuite].PublicKey(pub); err != nil {
		return nil, err
	}
	return pub, nil
}
