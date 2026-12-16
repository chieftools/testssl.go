// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

// Package ciphers parses testssl.sh's etc/cipher-mapping.txt.
package ciphers

import (
	"bufio"
	"bytes"
	"strconv"
	"strings"
	"sync"

	"github.com/chieftools/testssl.go/upstream"
)

// Cipher is one line of cipher-mapping.txt.
type Cipher struct {
	// Code is the cipher suite code as testssl.sh writes it in finding IDs and texts, without the "x" those
	// put before it: lower case hex, a leading 00 byte dropped ("0a" for 0x00,0x0A, "c02f" for 0xC0,0x2F,
	// "0700c0" for SSLv2).
	Code     string
	Bytes    []byte
	OpenSSL  string
	RFC      string
	Protocol string // SSLv2, SSLv3, TLSv1, TLSv1.2, TLSv1.3 as written in the file
	Kx       string // without "Kx="
	Au       string
	Enc      string // e.g. "AESGCM(128)"
	Mac      string
	Export   bool
	// Bits is the encryption strength from Enc, 0 for Enc=None (testssl.sh's arithmetic treats "None" as 0).
	Bits int
	// NoEnc is set for Enc=None.
	NoEnc bool
}

var (
	once   sync.Once
	byCode map[string]*Cipher
	all    []*Cipher
)

func load() {
	byCode = map[string]*Cipher{}
	sc := bufio.NewScanner(bytes.NewReader(upstream.MustRead("cipher-mapping.txt")))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 9 || f[1] != "-" {
			continue
		}
		c := &Cipher{OpenSSL: f[2], RFC: f[3], Protocol: f[4]}
		for _, part := range strings.Split(f[0], ",") {
			v, err := strconv.ParseUint(strings.TrimPrefix(part, "0x"), 16, 8)
			if err != nil {
				continue
			}
			c.Bytes = append(c.Bytes, byte(v))
		}
		c.Code = CodeOf(c.Bytes)
		c.Kx = strings.TrimPrefix(f[5], "Kx=")
		c.Au = strings.TrimPrefix(f[6], "Au=")
		c.Enc = strings.TrimPrefix(f[7], "Enc=")
		c.Mac = strings.TrimPrefix(f[8], "Mac=")
		c.Export = len(f) > 9 && f[9] == "export"
		if open := strings.IndexByte(c.Enc, '('); open >= 0 {
			c.Bits, _ = strconv.Atoi(strings.TrimSuffix(c.Enc[open+1:], ")"))
		} else {
			c.NoEnc = true
		}
		byCode[c.Code] = c
		all = append(all, c)
	}
}

// CodeOf formats cipher suite bytes the way testssl.sh does in IDs, see Cipher.Code.
func CodeOf(b []byte) string {
	if len(b) == 2 && b[0] == 0 {
		b = b[1:]
	}
	var sb strings.Builder
	for _, x := range b {
		sb.WriteString(strconv.FormatUint(uint64(x)|0x100, 16)[1:])
	}
	return sb.String()
}

// ByCode looks up a cipher by its testssl.sh code, with or without the leading "x".
func ByCode(code string) (*Cipher, bool) {
	once.Do(load)
	c, ok := byCode[strings.TrimPrefix(strings.ToLower(code), "x")]
	return c, ok
}

// All returns all ciphers in file order.
func All() []*Cipher {
	once.Do(load)
	return all
}

var (
	nameOnce sync.Once
	byName   map[string]*Cipher
)

// ByName looks up a cipher by its OpenSSL name, or by its RFC name (TLS 1.3 suites only have RFC names). For
// names that occur more than once (SSLv2 and SSLv3/TLS variants) the TLS cipher wins.
func ByName(name string) (*Cipher, bool) {
	once.Do(load)
	nameOnce.Do(func() {
		byName = map[string]*Cipher{}
		for _, c := range all {
			for _, n := range []string{c.RFC, c.OpenSSL} {
				if prev, ok := byName[n]; ok && prev.Protocol != "SSLv2" {
					continue
				}
				byName[n] = c
			}
		}
	})
	c, ok := byName[name]
	return c, ok
}
