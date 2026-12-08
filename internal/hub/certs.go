package hub

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// The private CA that signs receiver (device) client certificates. nginx
// verifies client certificates against ca.pem; the hub then maps the
// certificate fingerprint to a device, so revoking a device takes effect
// immediately without a CRL.
//
// RSA keys and legacy (3DES) PKCS#12 are used on purpose: they import
// cleanly on iOS, macOS, Android and Windows.

const (
	caDirName  = "ca"
	caCertFile = "ca.pem"
	caKeyFile  = "ca-key.pem"
)

type clientCA struct {
	cert *x509.Certificate
	key  *rsa.PrivateKey
}

// CACertPath is where the CA certificate lives; point nginx's
// ssl_client_certificate at it.
func CACertPath(dataDir string) string { return filepath.Join(dataDir, caDirName, caCertFile) }

// loadOrCreateCA loads the CA from dataDir/ca, creating it on first use.
func loadOrCreateCA(dataDir string) (*clientCA, bool, error) {
	dir := filepath.Join(dataDir, caDirName)
	certPEM, err1 := os.ReadFile(filepath.Join(dir, caCertFile))
	keyPEM, err2 := os.ReadFile(filepath.Join(dir, caKeyFile))
	if err1 == nil && err2 == nil {
		ca, err := parseCA(certPEM, keyPEM)
		return ca, false, err
	}
	for _, err := range []error{err1, err2} {
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, false, err
		}
	}
	if err1 == nil || err2 == nil {
		return nil, false, fmt.Errorf("%s: found only one of %s and %s", dir, caCertFile, caKeyFile)
	}

	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, false, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          randSerial(),
		Subject:               pkix.Name{CommonName: "Notify Hub client CA", Organization: []string{"Notify Hub"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(20, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, false, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, err
	}
	keyOut := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	certOut := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := writeFileAtomic(filepath.Join(dir, caKeyFile), keyOut, 0o600); err != nil {
		return nil, false, err
	}
	// Public; nginx's master process (root) reads it at startup.
	if err := writeFileAtomic(filepath.Join(dir, caCertFile), certOut, 0o644); err != nil {
		return nil, false, err
	}
	ca, err := parseCA(certOut, keyOut)
	return ca, true, err
}

func parseCA(certPEM, keyPEM []byte) (*clientCA, error) {
	cb, _ := pem.Decode(certPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return nil, errors.New("CA files are not valid PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKCS1PrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	return &clientCA{cert: cert, key: key}, nil
}

func randSerial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return n
}

// FingerprintSHA256 matches Cloudflare's cf.tls_client_auth.cert_fingerprint_sha256:
// lowercase hex SHA-256 of the DER certificate.
func FingerprintSHA256(der []byte) string {
	h := sha256.Sum256(der)
	return hex.EncodeToString(h[:])
}

// normalizeFingerprint lowercases and drops colons and spaces.
func normalizeFingerprint(s string) string {
	return strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(strings.TrimSpace(s)))
}

// parseClientCertPEM reads the first certificate from PEM text.
func parseClientCertPEM(text string) (*x509.Certificate, error) {
	rest := []byte(text)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return nil, errors.New("no PEM certificate found")
		}
		if b.Type == "CERTIFICATE" {
			return x509.ParseCertificate(b.Bytes)
		}
	}
}

// Fingerprint matches nginx's $ssl_client_fingerprint: lowercase hex SHA-1
// of the DER certificate. (It identifies a certificate nginx has already
// verified against the CA; it is not what makes the certificate trusted.)
func Fingerprint(der []byte) string {
	h := sha1.Sum(der)
	return hex.EncodeToString(h[:])
}

type issuedCert struct {
	P12         []byte
	Password    string
	Fingerprint string // SHA-1
	SHA256      string
	NotAfter    time.Time
}

// issue creates a client certificate and key for name, bundled with the CA
// certificate in a password-protected PKCS#12 file.
func (ca *clientCA) issue(name string, validity time.Duration) (*issuedCert, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	notAfter := now.Add(validity)
	if notAfter.After(ca.cert.NotAfter) {
		notAfter = ca.cert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: randSerial(),
		Subject:      pkix.Name{CommonName: name, Organization: []string{"Notify Hub device"}},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	// Short enough to type on a phone, long enough to protect a file in transit.
	password := newCode() + "-" + newCode() + "-" + newCode()
	p12, err := pkcs12.LegacyDES.Encode(key, cert, []*x509.Certificate{ca.cert}, password)
	if err != nil {
		return nil, err
	}
	return &issuedCert{P12: p12, Password: password, Fingerprint: Fingerprint(der), SHA256: FingerprintSHA256(der), NotAfter: notAfter}, nil
}
