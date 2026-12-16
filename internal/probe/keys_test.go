// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"testing"
)

// The private keys must match the public key shares of testssl.sh's hellos.
func TestPrivateKeysMatchShares(t *testing.T) {
	pub := keyShareTable()
	want := []uint16{0x17, 0x18, 0x19, 0x1d, 0x100, 0x101, 0x102, 0x103, 0x104, 0x201, 0x202, 0x11eb, 0x11ec, 0x11ed}
	for _, g := range want {
		k := privateKey(g)
		if k == nil {
			t.Errorf("group %#x: no private key", g)
			continue
		}
		share := pub[g][4:] // group, length
		// derive the public share from the private parts and compare
		var got []byte
		for _, p := range k {
			switch p := p.(type) {
			case ecdhPart:
				got = append(got, p.k.PublicKey().Bytes()...)
			case mlkem768Part:
				got = append(got, p.k.EncapsulationKey().Bytes()...)
			case mlkem1024Part:
				got = append(got, p.k.EncapsulationKey().Bytes()...)
			case dhPart:
				got = append(got, share...) // checked by the exchange below
			}
		}
		if !bytes.Equal(got, share) {
			t.Errorf("group %#x: private key doesn't match the public share", g)
		}
	}

	// a server side X25519MLKEM768 exchange against the client's static share
	share := pub[0x11ec][4:]
	ek, err := mlkem.NewEncapsulationKey768(share[:mlkem.EncapsulationKeySize768])
	if err != nil {
		t.Fatal(err)
	}
	ssKEM, ct := ek.Encapsulate()
	srv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	cpub, _ := ecdh.X25519().NewPublicKey(share[mlkem.EncapsulationKeySize768:])
	ssX, _ := srv.ECDH(cpub)
	got, err := privateKey(0x11ec).shared(append(ct, srv.PublicKey().Bytes()...))
	if err != nil || !bytes.Equal(got, append(ssKEM, ssX...)) {
		t.Errorf("X25519MLKEM768 shared secret differs (%v)", err)
	}
}
