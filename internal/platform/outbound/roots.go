package outbound

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
)

// maxCAFile bounds the file of additional certificate authorities.
const maxCAFile = 1 << 20

// RootsWith returns the system roots with the certificate authorities of the PEM file
// added (integrations.ca_file): for a Jira Data Center signed by a company
// CA, without replacing the roots that Jira Cloud needs. Every PEM block must be a
// valid certificate and there must be at least one, so that a wrong file fails at
// startup instead of at the first request. It also returns how many were added.
func RootsWith(file string) (*x509.CertPool, int, error) {
	f, err := os.Open(file) //nolint:gosec // G304: the operator's configured file.
	if err != nil {
		return nil, 0, fmt.Errorf("integrations.ca_file: %w", err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxCAFile+1))
	if err != nil {
		return nil, 0, fmt.Errorf("integrations.ca_file: %w", err)
	}
	if len(data) > maxCAFile {
		return nil, 0, errors.New("integrations.ca_file: larger than 1 MiB")
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		// Without system roots (e.g. no CA bundle in the image) only the file counts.
		pool = x509.NewCertPool()
	}
	n := 0
	for rest := data; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, 0, fmt.Errorf("integrations.ca_file: unexpected PEM block %q", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, 0, fmt.Errorf("integrations.ca_file: certificate %d: %w", n+1, err)
		}
		pool.AddCert(cert)
		n++
	}
	if n == 0 {
		return nil, 0, errors.New("integrations.ca_file: no PEM certificate found")
	}
	return pool, n, nil
}
