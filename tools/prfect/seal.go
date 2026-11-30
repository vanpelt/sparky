package main

import (
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
)

// Sealed box format, shared with web/crypto.js:
//
//	suite id (1 byte) || HPKE.Seal(accountPub, info, plaintext)
//	plaintext = u32be(len(meta)) || meta JSON || content
//
// The first byte names a BoxSuite: the whole HPKE ciphersuite plus the info
// string. Each account records the suite its key belongs to
// (users.account_suite), so a new suite, such as the post-quantum one in
// docs/POST-QUANTUM.md, is a new entry in boxSuites and in SUITES in crypto.js,
// not a format change. Readers dispatch on the byte and keep old suites
// readable forever; writers seal with the recipient account's suite.
//
// Suite 2 is RFC 9180 base mode, single-shot,
// DHKEM(P-256, HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM. Single-shot Seal
// returns enc || ciphertext, so a box is 1 + 65 + len(plaintext) + 16 bytes.
// The browser uses hpke-js (web/vendor/hpke.js) with the same suite, and
// testdata/ holds the RFC test vector both sides are checked against.
//
// P-256 rather than X25519 on purpose: it is the curve the Secure Enclave
// speaks, so a device key can join later.
//
// Suite 1 was the first prototype's hand-rolled ECIES. Only the browser can
// still open it (crypto.js openV1), and nothing writes it.

type BoxSuite struct {
	ID     byte // first byte of every box, and users.account_suite
	Name   string
	KEM    hpke.KEM
	KDF    hpke.KDF
	AEAD   hpke.AEAD
	Info   []byte
	PubLen int // serialized public key
	EncLen int // encapsulated key at the front of the HPKE output
}

var boxSuites = map[byte]*BoxSuite{
	2: {
		ID: 2, Name: "DHKEM(P-256,HKDF-SHA256)/HKDF-SHA256/AES-256-GCM",
		KEM: hpke.DHKEM(ecdh.P256()), KDF: hpke.HKDFSHA256(), AEAD: hpke.AES256GCM(),
		Info: []byte("prfect/v2/box"), PubLen: 65, EncLen: 65,
	},
	// 3 is reserved for the hybrid post-quantum suite; see docs/POST-QUANTUM.md:
	// hpke.MLKEM768X25519() (X-Wing, 0x647a), PubLen 1216, EncLen 1120.
}

// defaultSuite is what new accounts get.
const defaultSuite byte = 2

func suiteByID(id byte) (*BoxSuite, error) {
	if s, ok := boxSuites[id]; ok {
		return s, nil
	}
	return nil, fmt.Errorf("box suite %d is not supported by this build", id)
}

// MinBox is the smallest possible box: id, enc, and an empty AEAD output.
func (s *BoxSuite) MinBox() int { return 1 + s.EncLen + 16 }

// PublicKey checks and parses an account public key for this suite.
func (s *BoxSuite) PublicKey(raw []byte) (hpke.PublicKey, error) {
	if len(raw) != s.PubLen {
		return nil, fmt.Errorf("suite %d wants a %d-byte public key, got %d", s.ID, s.PubLen, len(raw))
	}
	return s.KEM.NewPublicKey(raw)
}

type SealMeta struct {
	Name     string `json:"name"`
	Type     string `json:"type,omitempty"`
	Size     int    `json:"size"`
	Source   string `json:"source,omitempty"`
	Modified int64  `json:"modified,omitempty"`
	Kind     string `json:"kind,omitempty"`  // "folder": a .tar.gz of the folder (folder.go); "database": a SQLite file
	Files    int    `json:"files,omitempty"` // folders: how many files
}

func seal(suite *BoxSuite, recipientPub []byte, meta SealMeta, content []byte) ([]byte, error) {
	pk, err := suite.PublicKey(recipientPub)
	if err != nil {
		return nil, err
	}
	mj, _ := json.Marshal(meta)
	pt := make([]byte, 4, 4+len(mj)+len(content))
	binary.BigEndian.PutUint32(pt, uint32(len(mj)))
	pt = append(append(pt, mj...), content...)
	ct, err := hpke.Seal(pk, suite.KDF, suite.AEAD, suite.Info, pt)
	if err != nil {
		return nil, err
	}
	return append([]byte{suite.ID}, ct...), nil
}

// open is only used by tests and selftest: the server never holds a private key.
func open(priv hpke.PrivateKey, box []byte) (SealMeta, []byte, error) {
	var meta SealMeta
	if len(box) == 0 {
		return meta, nil, errors.New("empty box")
	}
	suite, err := suiteByID(box[0])
	if err != nil {
		return meta, nil, err
	}
	if len(box) < suite.MinBox() {
		return meta, nil, errors.New("short box")
	}
	if priv.KEM().ID() != suite.KEM.ID() {
		return meta, nil, fmt.Errorf("box is suite %d, key is for KEM %#04x", suite.ID, priv.KEM().ID())
	}
	pt, err := hpke.Open(priv, suite.KDF, suite.AEAD, suite.Info, box[1:])
	if err != nil {
		return meta, nil, err
	}
	return parsePlaintext(pt)
}

// parsePlaintext splits u32be(len meta) || meta JSON || content.
func parsePlaintext(pt []byte) (SealMeta, []byte, error) {
	var meta SealMeta
	if len(pt) < 4 {
		return meta, nil, errors.New("short plaintext")
	}
	n := binary.BigEndian.Uint32(pt)
	if int(n) > len(pt)-4 {
		return meta, nil, fmt.Errorf("bad meta length")
	}
	if err := json.Unmarshal(pt[4:4+n], &meta); err != nil {
		return meta, nil, err
	}
	return meta, pt[4+n:], nil
}

// dhkemKey wraps a P-256 key for open (tests and selftest).
func dhkemKey(priv *ecdh.PrivateKey) hpke.PrivateKey {
	k, err := hpke.NewDHKEMPrivateKey(priv)
	if err != nil {
		panic(err)
	}
	return k
}

func fingerprint(pub []byte) string {
	h := sha256.Sum256(pub)
	return fmt.Sprintf("%x", h[:10])
}
