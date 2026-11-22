package delegation

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
)

// SplitBundle parses a PEM trust bundle into self-signed roots and intermediates (CA certificates
// whose issuer differs from their subject). Anything that is not a CA certificate is an error.
func SplitBundle(pemData []byte) (roots, intermediates []*x509.Certificate, err error) {
	for rest := pemData; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := ParseCertificate(b.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("trust bundle: %w", err)
		}
		if !c.BasicConstraintsValid || !c.IsCA {
			return nil, nil, errors.New("trust bundle: non-CA certificate")
		}
		if bytes.Equal(c.RawIssuer, c.RawSubject) {
			roots = append(roots, c)
		} else {
			intermediates = append(intermediates, c)
		}
	}
	if len(roots) == 0 {
		return nil, nil, errors.New("trust bundle: no root")
	}
	return roots, intermediates, nil
}
