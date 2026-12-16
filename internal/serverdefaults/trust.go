// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package serverdefaults

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/chieftools/testssl.go/upstream"
)

// storeNames are the root stores of etc/*.pem in the order bash's glob lists them.
var storeNames = []string{"Apple", "Java", "Linux", "Microsoft", "Mozilla"}

// Store is a root store testssl.sh checks the chain of trust against.
type Store struct {
	Name  string
	Roots []*x509.Certificate
}

// RootStores returns the stores in the order testssl.sh checks them: the ones in upstream/etc. Tests in other
// packages replace it to trust a CA of their own (see internal/testcert).
var RootStores = func() []Store {
	storesOnce.Do(loadStores)
	return stores
}

var (
	storesOnce sync.Once
	stores     []Store
)

func loadStores() {
	for _, name := range storeNames {
		st := Store{Name: name}
		rest := upstream.MustRead(name + ".pem")
		for {
			var block *pem.Block
			if block, rest = pem.Decode(rest); block == nil {
				break
			}
			if c, err := x509.ParseCertificate(block.Bytes); err == nil {
				st.Roots = append(st.Roots, c)
			}
		}
		stores = append(stores, st)
	}
}

// OpenSSL's verify error codes that testssl.sh names (verify_retcode_helper).
const (
	errIssuerMissing   = 2
	errNotYetValid     = 9
	errExpired         = 10
	errSelfSigned      = 18
	errSelfSignedChain = 19
	errNoLocalIssuer   = 20
	errInvalidCA       = 24
	errPurpose         = 26
)

func retcodeText(code int) string {
	switch code {
	case 26:
		return "(unsupported certificate purpose)"
	case 24:
		return "(certificate unreadable)"
	case 21:
		return "(chain incomplete, only 1 cert provided)"
	case 20:
		return "(chain incomplete)"
	case 19:
		return "(self signed CA in chain)"
	case 18:
		return "(self signed)"
	case 10:
		return "(expired)"
	case 9:
		return "(not yet valid)"
	case 2:
		return "(issuer cert missing)"
	}
	return fmt.Sprintf(" (unknown, pls report) %d", code)
}

// chainOfTrust is determine_trust: `openssl verify -trusted_first -purpose sslserver` against each store.
// caps are the grade caps it sets.
func chainOfTrust(leaf *x509.Certificate, untrusted []*x509.Certificate, now time.Time) (sev, text string, caps []Cap, good bool) {
	all := RootStores()
	codes := make([]int, len(all))
	allOK, someOK := true, false
	for i, st := range all {
		codes[i] = verify(leaf, untrusted, st.Roots, now)
		if codes[i] == 0 {
			someOK = true
		} else {
			allOK = false
		}
	}
	trustCap := func(code string) Cap {
		if strings.Contains(code, "chain incomplete") {
			return Cap{"B", "Issues with chain of trust " + code}
		}
		return Cap{"T", "Issues with chain of trust " + code}
	}
	if allOK {
		return "OK", "passed.", nil, true
	}
	if !someOK {
		code := retcodeText(codes[0])
		return "CRITICAL", "failed " + code + ".", []Cap{trustCap(code)}, false
	}
	// both lists are built by prepending; failures with Java's store don't cap the grade
	var okWas, notOKWas string
	for i, st := range all {
		if codes[i] == 0 {
			okWas = st.Name + " " + okWas
			continue
		}
		code := retcodeText(codes[i])
		notOKWas = st.Name + " " + code + " " + notOKWas
		if !strings.Contains(st.Name, "Java") {
			caps = append(caps, trustCap(code))
		}
	}
	return "CRITICAL", strings.TrimSpace("Some certificate trust checks failed -> " + notOKWas + " , OK -> " + okWas), caps, true
}

// verify builds the chain like OpenSSL's build_chain with trusted_first, then checks purposes and validity
// periods, and returns the first error `openssl verify` prints (0 if none).
func verify(leaf *x509.Certificate, untrusted, store []*x509.Certificate, now time.Time) int {
	chain := []*x509.Certificate{leaf}
	trusted := 0 // index of the first certificate from the store, 0 for none
	for cur := leaf; ; {
		if iss := findIssuer(cur, store, chain, now); iss != nil {
			chain = append(chain, iss)
			if trusted == 0 {
				trusted = len(chain) - 1
			}
			if selfSigned(iss) {
				break
			}
			cur = iss
			continue
		}
		if trusted != 0 {
			return errIssuerMissing // the store's certificate isn't a root and its issuer isn't in the store
		}
		if selfSigned(cur) {
			if len(chain) == 1 {
				return errSelfSigned
			}
			return errSelfSignedChain
		}
		iss := findIssuer(cur, untrusted, chain, now)
		if iss == nil {
			// build_chain reports 20 for any incomplete chain; 21 ("only 1 cert provided") only comes from
			// partial chain verification, which testssl.sh doesn't ask for
			return errNoLocalIssuer
		}
		chain = append(chain, iss)
		cur = iss
	}

	// check_extensions: CA flags and the sslserver purpose of the certificates not from the store
	for i := 0; i < trusted; i++ {
		c := chain[i]
		if i > 0 && !c.IsCA && c.BasicConstraintsValid {
			return errInvalidCA
		}
		if !serverPurpose(c) {
			return errPurpose
		}
	}
	// internal_verify checks validity periods from the top of the chain down
	for i := len(chain) - 1; i >= 0; i-- {
		if now.Before(chain[i].NotBefore) {
			return errNotYetValid
		}
		if now.After(chain[i].NotAfter) {
			return errExpired
		}
	}
	return 0
}

var (
	oidServerAuth = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}
	oidAnyEKU     = asn1.ObjectIdentifier{2, 5, 29, 37, 0}
	oidMSSGC      = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 10, 3, 3}
	oidNSSGC      = asn1.ObjectIdentifier{2, 16, 840, 1, 113730, 4, 1}
)

// serverPurpose: an extended key usage, if present, allows TLS server authentication.
func serverPurpose(c *x509.Certificate) bool {
	if len(c.ExtKeyUsage) == 0 && len(c.UnknownExtKeyUsage) == 0 {
		return true
	}
	for _, u := range c.ExtKeyUsage {
		if u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny ||
			u == x509.ExtKeyUsageMicrosoftServerGatedCrypto || u == x509.ExtKeyUsageNetscapeServerGatedCrypto {
			return true
		}
	}
	return false
}

// findIssuer is OpenSSL's find_issuer: the first candidate that issued cur and is valid now, else the one
// that expires last. Certificates already in the chain don't count.
func findIssuer(cur *x509.Certificate, pool, chain []*x509.Certificate, now time.Time) *x509.Certificate {
	var best *x509.Certificate
	for _, c := range pool {
		if !issued(cur, c) || contains(chain, c) {
			continue
		}
		if !now.Before(c.NotBefore) && !now.After(c.NotAfter) {
			return c
		}
		if best == nil || c.NotAfter.After(best.NotAfter) {
			best = c
		}
	}
	return best
}

func contains(chain []*x509.Certificate, c *x509.Certificate) bool {
	for _, x := range chain {
		if bytes.Equal(x.Raw, c.Raw) {
			return true
		}
	}
	return false
}

func selfSigned(c *x509.Certificate) bool { return issued(c, c) }

// issued is OpenSSL's check_issued: the names match, the key identifiers don't contradict each other, and
// the issuer's key type fits the signature.
func issued(c, issuer *x509.Certificate) bool {
	if canonicalName(c.RawIssuer) != canonicalName(issuer.RawSubject) {
		return false
	}
	if len(c.AuthorityKeyId) > 0 && len(issuer.SubjectKeyId) > 0 && !bytes.Equal(c.AuthorityKeyId, issuer.SubjectKeyId) {
		return false
	}
	return keyFitsSignature(issuer.PublicKeyAlgorithm, c.SignatureAlgorithm)
}

func keyFitsSignature(k x509.PublicKeyAlgorithm, s x509.SignatureAlgorithm) bool {
	switch s {
	case x509.UnknownSignatureAlgorithm:
		return true
	case x509.ECDSAWithSHA1, x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512:
		return k == x509.ECDSA
	case x509.PureEd25519:
		return k == x509.Ed25519
	case x509.DSAWithSHA1, x509.DSAWithSHA256:
		return k == x509.DSA
	}
	return k == x509.RSA
}

// canonicalName approximates OpenSSL's canonical name encoding: attribute types with their values in lower
// case and with runs of white space collapsed.
func canonicalName(raw []byte) string {
	var b strings.Builder
	for _, l := range nameLines(raw) {
		b.WriteString(strings.ToLower(strings.Join(strings.Fields(l), " ")))
		b.WriteByte('\n')
	}
	return b.String()
}
