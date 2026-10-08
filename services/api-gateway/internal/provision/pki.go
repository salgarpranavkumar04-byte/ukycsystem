package provision

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// The development PKI for institution nodes. One CA, made once and reused, so
// issuing a new node's certificate never invalidates another's; one client
// certificate for uKYC's core; one server certificate per node, named by its
// node id. A real deployment's certificates come from its own PKI.

const certLifetime = 365 * 24 * time.Hour

// CoreCommonName is uKYC's core client certificate name.
const CoreCommonName = "ukyc-core"

type CA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// EnsurePKI makes the CA and the core's client certificate if they do not
// exist, and loads the CA either way.
func EnsurePKI(dir string) (*CA, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	caPath := filepath.Join(dir, "ca")
	if _, err := os.Stat(caPath + ".pem"); errors.Is(err, os.ErrNotExist) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		tmpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "ukyc development institution-node CA"},
			NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(certLifetime), IsCA: true,
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			return nil, err
		}
		if err := writePair(dir, "ca", der, key); err != nil {
			return nil, err
		}
	}
	c, err := loadCA(dir)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(dir, "core.pem")); errors.Is(err, os.ErrNotExist) {
		if _, err := c.issue(dir, "core", CoreCommonName, x509.ExtKeyUsageClientAuth, nil); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func loadCA(dir string) (*CA, error) {
	certPEM, err := os.ReadFile(filepath.Join(dir, "ca.pem")) //nolint:gosec // the provisioner's own PKI directory
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, "ca.key")) //nolint:gosec // as above
	if err != nil {
		return nil, err
	}
	cb, _ := pem.Decode(certPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return nil, errors.New("provision: the CA files are not PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	return &CA{cert: cert, key: key}, nil
}

// IssueNode issues a node's server certificate, named by its node id, into
// dir/node.pem and node.key, and returns the SHA-256 of its DER.
func (c *CA) IssueNode(dir, nodeID string) ([]byte, error) {
	return c.issue(dir, "node", nodeID, x509.ExtKeyUsageServerAuth, []string{nodeID, "localhost"})
}

func (c *CA) issue(dir, name, cn string, usage x509.ExtKeyUsage, dns []string) ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(certLifetime),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, DNSNames: dns}
	if usage == x509.ExtKeyUsageServerAuth {
		tmpl.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, err
	}
	if err := writePair(dir, name, der, key); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	return sum[:], nil
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	return n
}

func writePair(dir, name string, der []byte, key *ecdsa.PrivateKey) error {
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(dir, name+".key"))
	if err := os.WriteFile(filepath.Join(dir, name+".pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil { //nolint:gosec // certificates are public
		return fmt.Errorf("provision: write %s certificate: %w", name, err)
	}
	return os.WriteFile(filepath.Join(dir, name+".key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o400)
}
