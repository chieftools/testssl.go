// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package serverdefaults

import (
	"crypto/dsa" //nolint:staticcheck // testssl.sh reports DSA keys
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // testssl.sh reports the SHA1 fingerprint
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
)

// cert is a parsed certificate plus what crypto/x509 leaves out.
type cert struct {
	der     []byte
	x       *x509.Certificate
	sigOID  asn1.ObjectIdentifier
	pssHash string // hash of an RSASSA-PSS signature as OpenSSL names it ("sha256")
	keyOID  asn1.ObjectIdentifier
	subject []string // the subject as `openssl x509 -nameopt multiline,sname,...` prints it, one line per RDN
	issuer  []string
	sans    []san // subject alternative names in certificate order
}

type san struct {
	kind  string // OpenSSL's label: "DNS", "IP Address", "email", "URI", "DirName", "Registered ID", "othername"
	value string
	raw   []byte // otherName: the type-id and value
}

var (
	oidSAN         = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidKeyUsage    = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidExtKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidSCT         = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}
	oidTLSFeature  = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24}
	oidRSAPSS      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidETSIVisible = asn1.ObjectIdentifier{0, 4, 0, 3523, 3, 1}
)

func parse(der []byte) (*cert, error) {
	x, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	c := &cert{der: der, x: x}
	var outer struct {
		TBS asn1.RawValue
		Alg pkix.AlgorithmIdentifier
		Sig asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &outer); err == nil {
		c.sigOID = outer.Alg.Algorithm
		if c.sigOID.Equal(oidRSAPSS) {
			c.pssHash = pssHash(outer.Alg.Parameters.FullBytes)
		}
	}
	var spki struct {
		Alg pkix.AlgorithmIdentifier
		Key asn1.BitString
	}
	if _, err := asn1.Unmarshal(x.RawSubjectPublicKeyInfo, &spki); err == nil {
		c.keyOID = spki.Alg.Algorithm
	}
	c.subject = nameLines(x.RawSubject)
	c.issuer = nameLines(x.RawIssuer)
	for _, e := range x.Extensions {
		if e.Id.Equal(oidSAN) {
			c.sans = parseSANs(e.Value)
		}
	}
	return c, nil
}

func pssHash(params []byte) string {
	var p struct {
		Hash pkix.AlgorithmIdentifier `asn1:"optional,explicit,tag:0"`
	}
	if len(params) == 0 {
		return "sha1 (default)"
	}
	if _, err := asn1.Unmarshal(params, &p); err != nil || len(p.Hash.Algorithm) == 0 {
		return "sha1 (default)"
	}
	return hashNames[p.Hash.Algorithm.String()]
}

var hashNames = map[string]string{
	"1.3.14.3.2.26": "sha1", "2.16.840.1.101.3.4.2.4": "sha224", "2.16.840.1.101.3.4.2.1": "sha256",
	"2.16.840.1.101.3.4.2.2": "sha384", "2.16.840.1.101.3.4.2.3": "sha512",
}

// shortNames are OpenSSL's short names of name attributes.
var shortNames = map[string]string{
	"2.5.4.3": "CN", "2.5.4.4": "SN", "2.5.4.5": "serialNumber", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST",
	"2.5.4.9": "street", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.12": "title", "2.5.4.13": "description",
	"2.5.4.15": "businessCategory", "2.5.4.17": "postalCode", "2.5.4.42": "GN", "2.5.4.43": "initials",
	"2.5.4.44": "generationQualifier", "2.5.4.46": "dnQualifier", "2.5.4.65": "pseudonym",
	"2.5.4.97": "organizationIdentifier", "1.2.840.113549.1.9.1": "emailAddress",
	"0.9.2342.19200300.100.1.25": "DC", "0.9.2342.19200300.100.1.1": "UID",
	"1.3.6.1.4.1.311.60.2.1.1": "jurisdictionL", "1.3.6.1.4.1.311.60.2.1.2": "jurisdictionST",
	"1.3.6.1.4.1.311.60.2.1.3": "jurisdictionC",
}

// nameLines prints a name the way `-nameopt multiline,-align,sname,-esc_msb,utf8,-space_eq` does: one line
// per RDN, indented, "CN=example.com", the values of a multi-valued RDN joined by " + ".
func nameLines(raw []byte) []string {
	var rdns pkix.RDNSequence
	if _, err := asn1.Unmarshal(raw, &rdns); err != nil {
		return nil
	}
	var out []string
	for _, rdn := range rdns {
		var parts []string
		for _, atv := range rdn {
			name, ok := shortNames[atv.Type.String()]
			if !ok {
				name = atv.Type.String()
			}
			parts = append(parts, name+"="+escCtrl(fmt.Sprint(atv.Value)))
		}
		out = append(out, "    "+strings.Join(parts, " + "))
	}
	return out
}

// RFC2253 prints a distinguished name (DER) as `-nameopt RFC2253,-esc_msb` does (testssl.sh's print_dn): the
// RDNs last to first joined by ",", the values of a multi-valued RDN by "+", special characters escaped with
// a backslash, attributes without a short name as the OID with the value's DER in hex.
func RFC2253(raw []byte) string {
	var rdns pkix.RDNSequence
	if rest, err := asn1.Unmarshal(raw, &rdns); err != nil || len(rest) > 0 {
		return ""
	}
	var out []string
	for i := len(rdns) - 1; i >= 0; i-- {
		var parts []string
		// OpenSSL reverses the attributes of a multi-valued RDN too (XN_FLAG_DN_REV reverses all entries)
		for j := len(rdns[i]) - 1; j >= 0; j-- {
			atv := rdns[i][j]
			name, ok := shortNames[atv.Type.String()]
			if !ok {
				der, err := asn1.Marshal(atv.Value)
				if err != nil {
					return ""
				}
				parts = append(parts, atv.Type.String()+"=#"+strings.ToUpper(hex.EncodeToString(der)))
				continue
			}
			parts = append(parts, name+"="+esc2253(fmt.Sprint(atv.Value)))
		}
		out = append(out, strings.Join(parts, "+"))
	}
	return strings.Join(out, ",")
}

// esc2253 is ASN1_STRFLGS_ESC_2253 with ESC_CTRL.
func esc2253(s string) string {
	var b strings.Builder
	for i, r := range s {
		switch {
		case strings.ContainsRune(",+\"<>;\\", r), (r == '#' || r == ' ') && i == 0, r == ' ' && i == len(s)-1:
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, "\\%02X", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// escCtrl escapes control characters the way OpenSSL's ASN1_STRFLGS_ESC_CTRL does.
func escCtrl(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			fmt.Fprintf(&b, "\\%02X", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// awkField is `awk -F'=' '/match/ { print $field }'` over lines, the output lines joined by "\n".
func awkField(lines []string, match string, field int) string {
	var out []string
	for _, l := range lines {
		if !strings.Contains(l, match) {
			continue
		}
		f := strings.Split(l, "=")
		switch {
		case field < 0:
			out = append(out, f[len(f)-1])
		case field < len(f):
			out = append(out, f[field])
		default:
			out = append(out, "")
		}
	}
	return strings.Join(out, "\n")
}

// cn is get_cn_from_cert: the values of the subject's "CN=" lines, each followed by a space.
func (c *cert) cn() string {
	var b strings.Builder
	for _, l := range c.subject {
		t := strings.TrimLeft(l, " \t")
		if strings.HasPrefix(t, "CN=") {
			b.WriteString(strings.TrimPrefix(t, "CN="))
			b.WriteString(" ")
		}
	}
	return b.String()
}

// identity is what compare_server_name_to_cert reads from the certificate.
func (c *cert) identity() *identity {
	id := &identity{}
	for _, l := range c.subject {
		if strings.Contains(l, "CN=") {
			id.cns = append(id.cns, strings.Split(l, "=")[1])
		}
	}
	for _, s := range c.sans {
		switch s.kind {
		case "DNS":
			id.dns = append(id.dns, strings.ReplaceAll(s.value, " ", ""))
		case "IP Address":
			id.ips = append(id.ips, strings.ReplaceAll(s.value, " ", ""))
		}
	}
	return id
}

type identity struct {
	cns, dns, ips []string
}

// parseSANs reads the GeneralNames of a subjectAltName extension in order, printed as OpenSSL does.
func parseSANs(b []byte) []san {
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(b, &seq); err != nil {
		return nil
	}
	var out []san
	rest := seq.Bytes
	for len(rest) > 0 {
		var gn asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &gn); err != nil {
			break
		}
		switch gn.Tag {
		case 0:
			out = append(out, san{kind: "othername", value: "<unsupported>", raw: gn.Bytes})
		case 1:
			out = append(out, san{kind: "email", value: string(gn.Bytes)})
		case 2:
			out = append(out, san{kind: "DNS", value: string(gn.Bytes)})
		case 4:
			out = append(out, san{kind: "DirName", value: dirName(gn.Bytes)})
		case 6:
			out = append(out, san{kind: "URI", value: string(gn.Bytes)})
		case 7:
			out = append(out, san{kind: "IP Address", value: ipString(gn.Bytes)})
		case 8:
			out = append(out, san{kind: "Registered ID", value: asn1OID(gn.Bytes)})
		}
	}
	return out
}

// ipString prints an address the way OpenSSL does: IPv6 as upper case hex groups without compression.
func ipString(b []byte) string {
	switch len(b) {
	case 4:
		return net.IP(b).String()
	case 16:
		var g []string
		for i := 0; i < 16; i += 2 {
			g = append(g, fmt.Sprintf("%X", int(b[i])<<8|int(b[i+1])))
		}
		return strings.Join(g, ":")
	}
	return "<invalid>"
}

func dirName(b []byte) string {
	var out strings.Builder
	for _, l := range nameLines(b) {
		out.WriteString("/" + strings.TrimSpace(l))
	}
	return out.String()
}

func asn1OID(b []byte) string {
	var oid asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(append([]byte{0x06, byte(len(b))}, b...), &oid); err != nil {
		return ""
	}
	return oid.String()
}

func (c *cert) hasExtension(oid asn1.ObjectIdentifier) ([]byte, bool) {
	for _, e := range c.x.Extensions {
		if e.Id.Equal(oid) {
			return e.Value, true
		}
	}
	return nil, false
}

// pemOneLine is pem_to_one_line as it ends up in the JSON report: the PEM header, the base64 without line
// breaks and the footer, joined by line feeds. pem_to_one_line joins them with `\\n` for printf %b; since
// upstream ecd4e791 the JSON writer turns that back into a line feed.
func pemOneLine(der []byte) string {
	return "-----BEGIN CERTIFICATE-----\n" + base64.StdEncoding.EncodeToString(der) + "\n-----END CERTIFICATE-----"
}

// sigAlgo is cert_signatureAlgorithm.
func (c *cert) sigAlgo() (sev, text string) {
	switch c.sigOID.String() {
	case "1.2.840.113549.1.1.5":
		return "MEDIUM", "SHA1 with RSA"
	case "1.2.840.113549.1.1.14":
		return "INFO", "SHA224 with RSA"
	case "1.2.840.113549.1.1.11":
		return "OK", "SHA256 with RSA"
	case "1.2.840.113549.1.1.12":
		return "OK", "SHA384 with RSA"
	case "1.2.840.113549.1.1.13":
		return "OK", "SHA512 with RSA"
	case "1.2.840.10045.4.1":
		return "MEDIUM", "ECDSA with SHA1"
	case "1.2.840.10045.4.3.1":
		return "INFO", "ECDSA with SHA224"
	case "1.2.840.10045.4.3.2":
		return "OK", "ECDSA with SHA256"
	case "1.2.840.10045.4.3.3":
		return "OK", "ECDSA with SHA384"
	case "1.2.840.10045.4.3.4":
		return "OK", "ECDSA with SHA512"
	case "1.2.840.10040.4.3":
		return "MEDIUM", "DSA with SHA1"
	case "2.16.840.1.101.3.4.3.1":
		return "INFO", "DSA with SHA224"
	case "2.16.840.1.101.3.4.3.2":
		return "OK", "DSA with SHA256"
	case "1.2.840.113549.1.1.10":
		switch c.pssHash {
		case "sha1":
			return "MEDIUM", "RSASSA-PSS with SHA1"
		case "sha224":
			return "INFO", "RSASSA-PSS with SHA224"
		case "sha256", "sha384", "sha512":
			return "OK", "RSASSA-PSS with " + strings.ToUpper(c.pssHash)
		}
		return "DEBUG", "RSASSA-PSS with " + c.pssHash
	case "1.2.840.113549.1.1.2":
		return "CRITICAL", "MD2"
	case "1.2.840.113549.1.1.3":
		return "CRITICAL", "MD4"
	case "1.2.840.113549.1.1.4":
		return "CRITICAL", "MD5"
	case "1.2.156.10197.1.501":
		return "INFO", "SM2 with SM3"
	}
	if name, ok := pqNames[c.sigOID.String()]; ok {
		return "OK", name
	}
	return "DEBUG", c.sigOID.String()
}

// pqNames are certificate_info's names for EdDSA, ML-DSA and SLH-DSA, from the signature algorithm case.
var pqNames = map[string]string{
	"1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65", "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s", "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
	"2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s", "2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
	"2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s", "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
	"2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s", "2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
	"2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s", "2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
	"2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s", "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
}

// key returns testssl.sh's short key algorithm, the key size it reports and, for the cert_keySize text, the
// RSA exponent or EC curve.
func (c *cert) key() (algo string, bits int, detail string) {
	switch k := c.x.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen(), fmt.Sprintf(" (exponent is %d)", k.E)
	case *ecdsa.PublicKey:
		return "EC", k.Curve.Params().BitSize, " (curve " + k.Curve.Params().Name + ")"
	case *dsa.PublicKey:
		return "DSA", k.P.BitLen(), ""
	case ed25519.PublicKey:
		return "EdDSA", 253, ""
	}
	switch o := c.keyOID.String(); {
	case o == "1.3.101.113":
		return "EdDSA", 456, ""
	case strings.HasPrefix(o, "2.16.840.1.101.3.4.3."):
		name := pqNames[o]
		if strings.HasPrefix(name, "ML-DSA") {
			return "ML-DSA", map[string]int{"ML-DSA-44": 2560, "ML-DSA-65": 4032, "ML-DSA-87": 4896}[name], ""
		}
		return "SLH-DSA", map[string]int{"128": 32, "192": 48, "256": 64}[name[len(name)-4:len(name)-1]], ""
	}
	return "", 0, ""
}

// keyName is cert_key_algo for EdDSA, ML-DSA and SLH-DSA keys.
func (c *cert) keyName() string {
	if _, ok := c.x.PublicKey.(ed25519.PublicKey); ok {
		return "Ed25519"
	}
	return pqNames[c.keyOID.String()]
}

// keyUsage is the X509v3 Key Usage line, "" without the extension.
func (c *cert) keyUsage() string {
	if _, ok := c.hasExtension(oidKeyUsage); !ok {
		return ""
	}
	names := []string{"Digital Signature", "Non Repudiation", "Key Encipherment", "Data Encipherment",
		"Key Agreement", "Certificate Sign", "CRL Sign", "Encipher Only", "Decipher Only"}
	var out []string
	for i, n := range names {
		if c.x.KeyUsage&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	return strings.Join(out, ", ")
}

var ekuNames = map[string]string{
	"1.3.6.1.5.5.7.3.1": "TLS Web Server Authentication", "1.3.6.1.5.5.7.3.2": "TLS Web Client Authentication",
	"1.3.6.1.5.5.7.3.3": "Code Signing", "1.3.6.1.5.5.7.3.4": "E-mail Protection",
	"1.3.6.1.5.5.7.3.5": "IPSec End System", "1.3.6.1.5.5.7.3.6": "IPSec Tunnel", "1.3.6.1.5.5.7.3.7": "IPSec User",
	"1.3.6.1.5.5.7.3.8": "Time Stamping", "1.3.6.1.5.5.7.3.9": "OCSP Signing", "2.5.29.37.0": "Any Extended Key Usage",
	"1.3.6.1.4.1.311.10.3.3": "Microsoft Server Gated Crypto", "2.16.840.1.113730.4.1": "Netscape Server Gated Crypto",
}

// extKeyUsage is the X509v3 Extended Key Usage line, "" without the extension.
func (c *cert) extKeyUsage() string {
	v, ok := c.hasExtension(oidExtKeyUsage)
	if !ok {
		return ""
	}
	var oids []asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(v, &oids); err != nil {
		return ""
	}
	var out []string
	for _, o := range oids {
		if n, ok := ekuNames[o.String()]; ok {
			out = append(out, n)
		} else {
			out = append(out, o.String())
		}
	}
	return strings.Join(out, ", ")
}

// mustStaple: the TLS feature extension asks for status_request (5).
func (c *cert) mustStaple() bool {
	v, ok := c.hasExtension(oidTLSFeature)
	if !ok {
		return false
	}
	var features []int
	if _, err := asn1.Unmarshal(v, &features); err != nil {
		return false
	}
	for _, f := range features {
		if f == 5 {
			return true
		}
	}
	return false
}

// etsiVisibility returns the ETSI TS 103 523-3 visibility names: fingerprint / access description.
func (c *cert) etsiVisibility() []string {
	var out []string
	for _, s := range c.sans {
		if s.kind != "othername" {
			continue
		}
		// an otherName's content: the type-id, then the value in an explicit [0]
		var typ asn1.ObjectIdentifier
		var val asn1.RawValue
		rest, err := asn1.Unmarshal(s.raw, &typ)
		if err != nil || !typ.Equal(oidETSIVisible) {
			continue
		}
		if _, err := asn1.Unmarshal(rest, &val); err != nil {
			continue
		}
		var vis struct {
			Fingerprint []byte
			Access      string `asn1:"utf8"`
		}
		if _, err := asn1.Unmarshal(val.Bytes, &vis); err != nil || len(vis.Fingerprint) != 10 {
			continue
		}
		out = append(out, string(vis.Fingerprint)+" / "+vis.Access)
	}
	return out
}

// fingerprint is `openssl x509 -fingerprint -sha1|-sha256` without the label and colons.
func fingerprint(der []byte, hash string) string {
	if hash == "sha1" {
		return fmt.Sprintf("%X", sha1.Sum(der))
	}
	return fmt.Sprintf("%X", sha256.Sum256(der))
}
