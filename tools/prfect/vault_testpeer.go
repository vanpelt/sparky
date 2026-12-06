//go:build prfecttest

package main

import "os"

// Built only with -tags prfecttest (e2e.mjs): PRFECT_TEST_VAULT_PEER=1 lets
// an unsigned process stand in for the Mac app on prfectd's socket. Never
// in a release: it would let any process of yours register a vault.
func init() {
	if os.Getenv("PRFECT_TEST_VAULT_PEER") == "1" {
		vaultPeerCheck = func([]byte) error { return nil }
	}
}
