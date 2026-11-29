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

// Sealed box format (v2), shared with web/crypto.js:
//
//	0x02 || HPKE.Seal(accountPub, info="prfect/v2/box", plaintext)
//
// HPKE is RFC 9180 base mode, single-shot, ciphersuite
// DHKEM(P-256, HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM. Single-shot Seal
// returns enc (65-byte uncompressed P-256) || ciphertext, so a box is
// 1 + 65 + len(plaintext) + 16 bytes. The browser uses hpke-js (vendored in
// web/vendor/hpke.js) with the same suite; testdata/ holds the RFC test vector
// both sides are checked against.
//
// plaintext = u32be(len(meta)) || meta JSON || content
//
// P-256 rather than X25519 on purpose: it is the curve the Secure Enclave
// speaks, so a device key can join later. hpke.MLKEM768P256 is the obvious
// post-quantum upgrade once browsers ship ML-KEM.

const sealVersion = 2

var (
	sealInfo = []byte("prfect/v2/box")
	sealKEM  = hpke.DHKEM(ecdh.P256())
	sealKDF  = hpke.HKDFSHA256()
	sealAEAD = hpke.AES256GCM()
)

type SealMeta struct {
	Name     string `json:"name"`
	Type     string `json:"type,omitempty"`
	Size     int    `json:"size"`
	Source   string `json:"source,omitempty"`
	Modified int64  `json:"modified,omitempty"`
}

func seal(recipient *ecdh.PublicKey, meta SealMeta, content []byte) ([]byte, error) {
	pk, err := hpke.NewDHKEMPublicKey(recipient)
	if err != nil {
		return nil, err
	}
	mj, _ := json.Marshal(meta)
	pt := make([]byte, 4, 4+len(mj)+len(content))
	binary.BigEndian.PutUint32(pt, uint32(len(mj)))
	pt = append(append(pt, mj...), content...)
	ct, err := hpke.Seal(pk, sealKDF, sealAEAD, sealInfo, pt)
	if err != nil {
		return nil, err
	}
	return append([]byte{sealVersion}, ct...), nil
}

// open is only used by tests: the server never holds a private key.
func open(priv *ecdh.PrivateKey, box []byte) (SealMeta, []byte, error) {
	var meta SealMeta
	if len(box) < 1+65+16 || box[0] != sealVersion {
		return meta, nil, errors.New("not a v2 sealed box")
	}
	sk, err := hpke.NewDHKEMPrivateKey(priv)
	if err != nil {
		return meta, nil, err
	}
	pt, err := hpke.Open(sk, sealKDF, sealAEAD, sealInfo, box[1:])
	if err != nil {
		return meta, nil, err
	}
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

func fingerprint(pub []byte) string {
	h := sha256.Sum256(pub)
	return fmt.Sprintf("%x", h[:10])
}
