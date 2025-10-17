package Certs

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"os"
	"strconv"
	"strings"
)

type Certs struct {
	cfg map[string]string
}

func NewCerts(c map[string]string) *Certs {
	return &Certs{
		cfg: c,
	}
}

func (c Certs) createPrivateKey() (*rsa.PrivateKey, error) {

	bitSize, err := strconv.Atoi(c.cfg["privatekey_size"])
	if err != nil {
		return nil, err
	}

	key, err := rsa.GenerateKey(rand.Reader, bitSize)
	if err != nil {
		return nil, err
	}

	keyPEM := pem.EncodeToMemory(
		&pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(key),
		},
	)
	privFilename := c.cfg["privatekey_file"]
	if c.cfg["privatekey_file"] == "privkey1.pem" {
		privFilename = c.cfg["cn"] + ".key"
	}
	err = os.WriteFile(privFilename, keyPEM, 0600)
	if err != nil {
		return nil, err
	}
	if printKey, err := strconv.ParseBool(c.cfg["print_privatekey"]); err == nil && printKey {
		fmt.Println(string(keyPEM))
	}
	return key, nil
}

// CreateCsr generates a Certificate Signing Request (CSR) and returns it as a byte array.
func (c Certs) CreateCsr() []byte {
	c.createPrivateKey()
	subj := pkix.Name{
		CommonName:         c.cfg["cn"],
		Country:            []string{c.cfg["RU"]},
		Province:           []string{c.cfg["province"]},
		Locality:           []string{c.cfg["city"]},
		Organization:       []string{c.cfg["organization"]},
		OrganizationalUnit: []string{c.cfg["organizationalunit"]},
	}

	dnsNames := strings.Split(c.cfg["dnsnames"], ",")

	rawSubj := subj.ToRDNSequence()
	asn1Subj, _ := asn1.Marshal(rawSubj)
	template := x509.CertificateRequest{
		RawSubject:         asn1Subj,
		SignatureAlgorithm: x509.SHA256WithRSA,
	}

	if dnsNames != nil && len(dnsNames) > 0 {
		template.DNSNames = dnsNames
	}

	cc, err := c.createPrivateKey()

	csrBytes, err := x509.CreateCertificateRequest(rand.Reader, &template, cc)
	if err != nil {
		fmt.Println(err)
	}

	pemCSR := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrBytes})

	err = os.WriteFile(c.cfg["csr_file"], pemCSR, 0660)
	if err != nil {
		panic(err)
	}

	if stdoutCert, err := strconv.ParseBool(c.cfg["stdout_certificate_request"]); err == nil && stdoutCert {
		pem.Encode(os.Stdout, &pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrBytes})
	}

	return pemCSR
}
