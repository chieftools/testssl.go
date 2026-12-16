// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"errors"
	"math/big"
)

// X448 (RFC 7748), which Go's crypto/ecdh lacks: testssl.sh's TLS13_KEY_SHARES has a key for it, and a
// server that prefers it answers s_client's hello with a HelloRetryRequest for it. One scalar
// multiplication per handshake, so math/big will do.

var (
	x448P   = new(big.Int).Sub(new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 448), new(big.Int).Lsh(big.NewInt(1), 224)), big.NewInt(1))
	x448A24 = big.NewInt(39081)
)

// x448 is X448(k, u), both little-endian, 56 bytes.
func x448(k, u []byte) ([]byte, error) {
	if len(k) != 56 || len(u) != 56 {
		return nil, errMalformed
	}
	sc := append([]byte{}, k...)
	sc[0] &= 252
	sc[55] |= 128
	le := func(b []byte) *big.Int {
		r := make([]byte, len(b))
		for i := range b {
			r[len(b)-1-i] = b[i]
		}
		return new(big.Int).SetBytes(r)
	}
	scalar, x1 := le(sc), new(big.Int).Mod(le(u), x448P)
	p := x448P
	mod := func(z *big.Int) *big.Int { return z.Mod(z, p) }
	x2, z2, x3, z3 := big.NewInt(1), big.NewInt(0), new(big.Int).Set(x1), big.NewInt(1)
	swap := uint(0)
	for t := 447; t >= 0; t-- {
		kt := scalar.Bit(t)
		if swap^kt == 1 {
			x2, x3 = x3, x2
			z2, z3 = z3, z2
		}
		swap = kt
		a := mod(new(big.Int).Add(x2, z2))
		aa := mod(new(big.Int).Mul(a, a))
		b := mod(new(big.Int).Sub(x2, z2))
		bb := mod(new(big.Int).Mul(b, b))
		e := mod(new(big.Int).Sub(aa, bb))
		c := mod(new(big.Int).Add(x3, z3))
		d := mod(new(big.Int).Sub(x3, z3))
		da := mod(new(big.Int).Mul(d, a))
		cb := mod(new(big.Int).Mul(c, b))
		x3 = mod(new(big.Int).Exp(new(big.Int).Add(da, cb), big.NewInt(2), p))
		z3 = mod(new(big.Int).Mul(x1, new(big.Int).Exp(new(big.Int).Sub(da, cb), big.NewInt(2), p)))
		x2 = mod(new(big.Int).Mul(aa, bb))
		z2 = mod(new(big.Int).Mul(e, new(big.Int).Add(aa, new(big.Int).Mul(x448A24, e))))
	}
	if swap == 1 {
		x2, z2 = x3, z3
	}
	out := mod(new(big.Int).Mul(x2, new(big.Int).Exp(z2, new(big.Int).Sub(p, big.NewInt(2)), p)))
	if out.Sign() == 0 {
		return nil, errors.New("x448: all-zero shared secret")
	}
	be := out.FillBytes(make([]byte, 56))
	for i, j := 0, len(be)-1; i < j; i, j = i+1, j-1 {
		be[i], be[j] = be[j], be[i]
	}
	return be, nil
}

type x448Part struct{ k []byte }

func (p x448Part) serverLen() int                  { return 56 }
func (p x448Part) shared(b []byte) ([]byte, error) { return x448(p.k, b) }
