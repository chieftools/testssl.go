// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

// Command hellolog is a TCP proxy for lab tests: it forwards connections to a server and logs the first
// record each client sends (its ClientHello) as hex, one line per connection, to compare what testssl.sh
// and testssl.go send and how many connections each makes.
package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"time"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:44331", "address to listen on")
	to := flag.String("to", "127.0.0.1:44330", "server to forward to")
	out := flag.String("out", "hellos.txt", "file to append the hellos to")
	flag.Parse()

	f, err := os.OpenFile(*out, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	var mu sync.Mutex
	n := 0
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		mu.Lock()
		n++
		id := n
		mu.Unlock()
		go func() {
			defer c.Close()
			s, err := net.DialTimeout("tcp", *to, 5*time.Second)
			if err != nil {
				return
			}
			defer s.Close()
			// the first record: 5 byte header, then its length (an SSLv2 hello has a 2 byte header)
			c.SetReadDeadline(time.Now().Add(10 * time.Second))
			hdr := make([]byte, 5)
			if _, err := io.ReadFull(c, hdr); err != nil {
				mu.Lock()
				fmt.Fprintf(f, "%d -\n", id)
				mu.Unlock()
				return
			}
			var rest []byte
			if hdr[0] == 0x16 {
				rest = make([]byte, int(hdr[3])<<8|int(hdr[4]))
			} else if hdr[0]&0x80 != 0 {
				rest = make([]byte, int(hdr[0]&0x7f)<<8|int(hdr[1])-3)
			}
			io.ReadFull(c, rest)
			c.SetReadDeadline(time.Time{})
			first := append(hdr, rest...)
			mu.Lock()
			fmt.Fprintf(f, "%d %s\n", id, hex.EncodeToString(first))
			mu.Unlock()
			s.Write(first)
			// when either side is done, close both: s_server serves one connection at a time
			done := make(chan struct{}, 2)
			go func() { io.Copy(s, c); done <- struct{}{} }()
			go func() { io.Copy(c, s); done <- struct{}{} }()
			<-done
		}()
	}
}
