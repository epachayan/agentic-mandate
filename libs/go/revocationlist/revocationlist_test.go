package revocationlist

import (
	"testing"
	"time"
)

// The values are part of the wire contract (contracts/delegation.md); changing one breaks every
// verifier that has not been redeployed.
func TestContractValues(t *testing.T) {
	if TokenType != "mandate-revocations+jwt" || EventType != "io.mandate.trust.revoked.v1" ||
		Subject != "mandate.trust.revoked" || FutureLeeway != 30*time.Second {
		t.Fatal("revocation list contract values changed")
	}
}
