// Package revocationlist holds the names both sides of the signed revocation list agree on: the
// trust authority that publishes it and every verifier that consumes it (contracts/delegation.md
// sections 8 and 10).
package revocationlist

import "time"

const (
	// TokenType is the JOSE "typ" of the signed revocation list.
	TokenType = "mandate-revocations+jwt"
	// EventType is the CloudEvent type announcing newly revoked serials.
	EventType = "io.mandate.trust.revoked.v1"
	// Subject is the NATS subject the revocation events are published on.
	Subject = "mandate.trust.revoked"
	// FutureLeeway is how far in the future a list's issued_at may be before verifiers refuse it.
	FutureLeeway = 30 * time.Second
)
