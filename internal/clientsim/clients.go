// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

// Package clientsim holds the simulated clients of testssl.sh (etc/client-simulation.txt), works out which of
// their hellos to replay against a server (the others follow from those that offered the same, see Simulate),
// and writes the browserSimulations section.
package clientsim

import (
	"bufio"
	"bytes"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/chieftools/testssl.go/upstream"
)

// Client is one simulated client.
type Client struct {
	Name, Short string
	// Ciphers are the TLS 1.2 and lower cipher suites (OpenSSL names), CipherSuites the TLS 1.3 ones, both in
	// the client's order.
	Ciphers, CipherSuites []string
	Curves                []string // supported groups in client order, OpenSSL names
	Lowest, Highest       uint16   // protocol versions, e.g. 0x0303
	MinDHBits, MaxDHBits  int      // -1 if no limit
	MinRSABits, MaxRSA    int
	MinECDSABits          int
	RequiresSHA2          bool
	Current               bool // shown by default
	HandshakeHex          string
	ALPN, Service         string
}

var (
	once    sync.Once
	clients []Client
	entry   = regexp.MustCompile(`^\s*([a-zA-Z0-9_]+)\+=\((.*)\)\s*$`)
)

func load() {
	cols := map[string][]string{}
	sc := bufio.NewScanner(bytes.NewReader(upstream.MustRead("client-simulation.txt")))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		m := entry.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		cols[m[1]] = append(cols[m[1]], strings.Trim(m[2], `"`))
	}
	split := func(s string) []string {
		if s == "" {
			return nil
		}
		return strings.Split(s, ":")
	}
	at := func(key string, i int) string {
		if i < len(cols[key]) {
			return cols[key][i]
		}
		return ""
	}
	num := func(key string, i int) int {
		n, err := strconv.Atoi(at(key, i))
		if err != nil {
			return -1
		}
		return n
	}
	ver := func(key string, i int) uint16 {
		v, _ := strconv.ParseUint(strings.TrimPrefix(at(key, i), "0x"), 16, 16)
		return uint16(v)
	}
	for i := range cols["short"] {
		clients = append(clients, Client{
			Name: at("names", i), Short: at("short", i),
			Ciphers: split(at("ch_ciphers", i)), CipherSuites: split(at("ciphersuites", i)),
			Curves: split(at("curves", i)), Lowest: ver("lowest_protocol", i), Highest: ver("highest_protocol", i),
			MinDHBits: num("minDhBits", i), MaxDHBits: num("maxDhBits", i),
			MinRSABits: num("minRsaBits", i), MaxRSA: num("maxRsaBits", i), MinECDSABits: num("minEcdsaBits", i),
			RequiresSHA2: at("requiresSha2", i) == "true", Current: at("current", i) == "true",
			HandshakeHex: at("handshakebytes", i), ALPN: at("alpn", i), Service: at("service", i),
		})
	}
}

// All returns every client in file order.
func All() []Client {
	once.Do(load)
	return clients
}

// Current returns the clients testssl.sh simulates by default.
func Current() []Client {
	var out []Client
	for _, c := range All() {
		if c.Current {
			out = append(out, c)
		}
	}
	return out
}
