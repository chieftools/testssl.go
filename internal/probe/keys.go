// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/mlkem"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io/fs"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/chieftools/testssl.go/upstream"
)

// testssl.sh's TLS 1.3 key shares are static: TLS13_PUBLIC_KEY_SHARES in its hellos, TLS13_KEY_SHARES the
// private keys it decrypts the server's reply with. groupKey is the private side of one group. A hybrid
// group has several parts, in the order of the key share on the wire.
type groupKey []kexPart

type kexPart interface {
	// serverLen is the length of this part of the server's key share
	serverLen() int
	shared(server []byte) ([]byte, error)
}

var errNoKey = errors.New("no private key for this group")

// shared computes the shared secret from the server's key share.
func (k groupKey) shared(server []byte) ([]byte, error) {
	var out []byte
	for _, p := range k {
		n := p.serverLen()
		if len(server) < n {
			return nil, errMalformed
		}
		s, err := p.shared(server[:n])
		if err != nil {
			return nil, err
		}
		out = append(out, s...)
		server = server[n:]
	}
	if len(server) != 0 {
		return nil, errMalformed
	}
	return out, nil
}

type ecdhPart struct{ k *ecdh.PrivateKey }

func (p ecdhPart) serverLen() int { return len(p.k.PublicKey().Bytes()) }
func (p ecdhPart) shared(b []byte) ([]byte, error) {
	pub, err := p.k.Curve().NewPublicKey(b)
	if err != nil {
		return nil, err
	}
	return p.k.ECDH(pub)
}

type mlkem768Part struct{ k *mlkem.DecapsulationKey768 }

func (p mlkem768Part) serverLen() int                  { return mlkem.CiphertextSize768 }
func (p mlkem768Part) shared(b []byte) ([]byte, error) { return p.k.Decapsulate(b) }

type mlkem1024Part struct{ k *mlkem.DecapsulationKey1024 }

func (p mlkem1024Part) serverLen() int                  { return mlkem.CiphertextSize1024 }
func (p mlkem1024Part) shared(b []byte) ([]byte, error) { return p.k.Decapsulate(b) }

// dhPart is finite field DH (RFC 7919 groups): the shared secret is padded to the size of the prime.
type dhPart struct{ p, x *big.Int }

func (d dhPart) serverLen() int { return (d.p.BitLen() + 7) / 8 }
func (d dhPart) shared(b []byte) ([]byte, error) {
	y := new(big.Int).SetBytes(b)
	if y.Cmp(big.NewInt(1)) <= 0 || y.Cmp(d.p) >= 0 {
		return nil, errMalformed
	}
	return new(big.Int).Exp(y, d.x, d.p).FillBytes(make([]byte, d.serverLen())), nil
}

var (
	oidMLKEM768  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	oidMLKEM1024 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}
	oidDH        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 3, 1}
	oidX448      = asn1.ObjectIdentifier{1, 3, 101, 111}
)

type pkcs8 struct {
	Version int
	Algo    struct {
		OID    asn1.ObjectIdentifier
		Params asn1.RawValue `asn1:"optional"`
	}
	PrivateKey []byte
}

// parsePart reads one PEM block of TLS13_KEY_SHARES; nil for keys Go can't use (brainpool, ML-KEM-512, ...).
func parsePart(b *pem.Block) kexPart {
	switch b.Type {
	case "EC PRIVATE KEY":
		k, err := x509.ParseECPrivateKey(b.Bytes)
		if err != nil {
			return nil
		}
		if e, err := k.ECDH(); err == nil {
			return ecdhPart{e}
		}
	case "PRIVATE KEY":
		if k, err := x509.ParsePKCS8PrivateKey(b.Bytes); err == nil {
			switch k := k.(type) {
			case *ecdh.PrivateKey:
				return ecdhPart{k}
			case *ecdsa.PrivateKey:
				if e, err := k.ECDH(); err == nil {
					return ecdhPart{e}
				}
			}
			return nil
		}
		var p pkcs8
		if _, err := asn1.Unmarshal(b.Bytes, &p); err != nil {
			return nil
		}
		switch {
		case p.Algo.OID.Equal(oidMLKEM768), p.Algo.OID.Equal(oidMLKEM1024):
			// the private key holds the seed, alone ([0]) or with the expanded key (SEQUENCE)
			var seed []byte
			var both struct{ Seed, Expanded []byte }
			if _, err := asn1.Unmarshal(p.PrivateKey, &both); err == nil {
				seed = both.Seed
			} else if raw := (asn1.RawValue{}); func() bool { _, err := asn1.Unmarshal(p.PrivateKey, &raw); return err == nil }() && raw.Tag == 0 {
				seed = raw.Bytes
			}
			if p.Algo.OID.Equal(oidMLKEM768) {
				if k, err := mlkem.NewDecapsulationKey768(seed); err == nil {
					return mlkem768Part{k}
				}
			} else if k, err := mlkem.NewDecapsulationKey1024(seed); err == nil {
				return mlkem1024Part{k}
			}
		case p.Algo.OID.Equal(oidX448):
			var k []byte
			if _, err := asn1.Unmarshal(p.PrivateKey, &k); err != nil || len(k) != 56 {
				return nil
			}
			return x448Part{k}
		case p.Algo.OID.Equal(oidDH):
			var params struct{ P, G *big.Int }
			var x *big.Int
			if _, err := asn1.Unmarshal(p.Algo.Params.FullBytes, &params); err != nil {
				return nil
			}
			if _, err := asn1.Unmarshal(p.PrivateKey, &x); err != nil {
				return nil
			}
			return dhPart{params.P, x}
		}
	}
	return nil
}

var (
	privOnce sync.Once
	privKeys map[uint16]groupKey
)

// privateKey returns testssl.sh's private key for a group, nil if there is none Go can use.
func privateKey(group uint16) groupKey {
	privOnce.Do(func() {
		privKeys = map[uint16]groupKey{}
		data, err := fs.ReadFile(upstream.Files, "etc/tls_data.txt")
		if err != nil {
			return
		}
		s := string(data)
		start := strings.Index(s, "readonly -a TLS13_KEY_SHARES=(")
		end := strings.Index(s, "readonly -a TLS13_PUBLIC_KEY_SHARES=(")
		if start < 0 || end < start {
			return
		}
		entry := regexp.MustCompile(`(?ms)^\[(0x[0-9a-fA-F]+)\]="(.*?)^"`)
		for _, m := range entry.FindAllStringSubmatch(s[start:end], -1) {
			g, err := strconv.ParseUint(m[1][2:], 16, 16)
			if err != nil {
				continue
			}
			var key groupKey
			rest := []byte(m[2])
			for {
				var b *pem.Block
				b, rest = pem.Decode(rest)
				if b == nil {
					break
				}
				if b.Type == "EC PARAMETERS" {
					continue
				}
				part := parsePart(b)
				if part == nil {
					key = nil
					break
				}
				key = append(key, part)
			}
			if key != nil {
				privKeys[uint16(g)] = key
			}
		}
	})
	return privKeys[group]
}
