// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"context"
	"encoding/binary"
	"io"
	"time"

	"github.com/chieftools/testssl.go/internal/ciphers"
	"github.com/chieftools/testssl.go/internal/model"
)

// the challenge of testssl.sh's SSLv2 hello
var sslv2Challenge = []byte{0x29, 0x22, 0xbe, 0xb3, 0x5a, 0x01, 0x8b, 0x04, 0xfe, 0x5f, 0x80, 0x03, 0xa0, 0x13, 0xeb, 0xc4}

// sslv2Ciphers are the SSLv2 cipher specs of cipher-mapping.txt, in file order (ciphers_by_strength -ssl2).
func sslv2Ciphers() [][]byte {
	var out [][]byte
	for _, c := range ciphers.All() {
		if len(c.Bytes) == 3 {
			out = append(out, c.Bytes)
		}
	}
	return out
}

// SSLv2Hello is testssl.sh's sslv2_sockets CLIENT-HELLO.
func SSLv2Hello(specs [][]byte) []byte {
	var cs []byte
	for _, s := range specs {
		cs = append(cs, s...)
	}
	body := []byte{0x01, 0x00, 0x02}
	body = append(body, u16(len(cs))...)
	body = append(body, 0x00, 0x00, 0x00, byte(len(sslv2Challenge)))
	body = append(body, cs...)
	body = append(body, sslv2Challenge...)
	return append([]byte{0x80 | byte(len(body)>>8), byte(len(body))}, body...)
}

// SSLv2Reply is a SERVER-HELLO: the server offers SSLv2 with these cipher specs.
type SSLv2Reply struct {
	Offered bool
	Specs   [][]byte
	Cert    []byte
}

// SSLv2 sends the SSLv2 hello with every SSLv2 cipher spec. The server's SERVER-HELLO lists all specs it
// has in common with the client, so one connection finds them all.
func (d *Dialer) SSLv2(ctx context.Context, addr string) (*SSLv2Reply, error) {
	var last error
	for attempt := 0; attempt <= d.Retries; attempt++ {
		c, err := d.dial(ctx, addr)
		if err != nil {
			last = err
			continue
		}
		c.SetDeadline(time.Now().Add(d.Timeout))
		r := &SSLv2Reply{}
		if _, err := c.Write(SSLv2Hello(sslv2Ciphers())); err != nil {
			c.Close()
			last = err
			continue
		}
		hdr := make([]byte, 2)
		_, err = io.ReadFull(c, hdr)
		if err == nil && hdr[0]&0x80 != 0 {
			body := make([]byte, int(hdr[0]&0x7f)<<8|int(hdr[1]))
			if _, err := io.ReadFull(c, body); err == nil {
				r.parse(body)
			}
		}
		c.Close()
		return r, nil // anything but a SERVER-HELLO means no SSLv2
	}
	return nil, last
}

func (r *SSLv2Reply) parse(b []byte) {
	// type 4, session ID hit, certificate type, version, certificate length, cipher specs length,
	// connection ID length, then the certificate and the cipher specs
	if len(b) < 11 || b[0] != 4 || binary.BigEndian.Uint16(b[3:]) != 0x0002 {
		return
	}
	certLen := int(binary.BigEndian.Uint16(b[5:]))
	specLen := int(binary.BigEndian.Uint16(b[7:]))
	if len(b) < 11+certLen+specLen {
		return
	}
	r.Offered = true
	r.Cert = b[11 : 11+certLen]
	specs := b[11+certLen : 11+certLen+specLen]
	for i := 0; i+3 <= len(specs); i += 3 {
		r.Specs = append(r.Specs, specs[i:i+3])
	}
}

// sslv2 records the SSLv2 verdict and cipher specs in the model.
func (sc *Scan) sslv2(ctx context.Context, s *model.Server) error {
	r, err := sc.D.SSLv2(ctx, sc.Target.Addr)
	if err != nil {
		return err
	}
	if !r.Offered {
		s.Protocols[model.SSLv2] = model.NotOffered
		return nil
	}
	s.Protocols[model.SSLv2] = model.Offered
	for _, spec := range r.Specs {
		oc := model.OfferedCipher{Protocol: model.SSLv2, Code: ciphers.CodeOf(spec)}
		if c, ok := ciphers.ByCode(oc.Code); ok {
			oc.KxAlgo = c.Kx
		}
		s.Ciphers = append(s.Ciphers, oc)
	}
	return nil
}
