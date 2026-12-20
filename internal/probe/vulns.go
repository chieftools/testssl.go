// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strings"
	"time"

	"go.chief.tools/testssl.go/internal/ciphers"
	"go.chief.tools/testssl.go/internal/model"
	"go.chief.tools/testssl.go/internal/ossl"
	"go.chief.tools/testssl.go/internal/vulns"
)

// The probes of run_vulnerabilities that need a connection. vulns.Needs says which a server needs; the
// rest of the section follows from the model. Each probe gives the verdict testssl.sh reports, which the
// vulns package puts into its finding.

// ErrProbeUnsupported: testssl.sh would make a handshake the probe can't make yet.
var ErrProbeUnsupported = errors.New("probe not supported yet")

// Vulns runs the probes vulns.Needs asks for and stores their verdicts in s.Probes. It needs the model of
// the earlier scans and the HTTP facts (headers.Facts). A probe that isn't supported yet leaves its verdict
// out and is reported in the error, after the other probes ran.
func (sc *Scan) Vulns(ctx context.Context, s *model.Server, o HTTPOptions) error {
	sc.mark(s)
	o = o.withDefaults(sc.Target)
	if s.Probes == nil {
		s.Probes = map[string]model.Verdict{}
	}
	var unsupported []string
	needs := vulns.Needs(s)
	for _, id := range needs {
		var v model.Verdict
		var err error
		switch id {
		case "heartbleed":
			v, err = sc.heartbleed(ctx, s)
		case "CCS":
			v, err = sc.ccs(ctx, s)
		case "opossum":
			v, err = sc.opossum(ctx, o)
		case "CRIME_TLS":
			v, err = sc.crime(ctx, s)
		case "BREACH":
			v, err = sc.breach(ctx, o)
		case "fallback_SCSV":
			v, err = sc.fallback(ctx, s)
		case "winshock":
			v, err = sc.winshock(ctx, o)
		case "ROBOT":
			v, err = sc.robot(ctx, s)
		case "ticketbleed":
			v, err = sc.ticketbleed(ctx, s)
		case "secure_renego":
			var client model.Verdict
			withClient := slices.Contains(needs, "secure_client_renego")
			v, client, err = sc.renego(ctx, s, withClient)
			if err == nil && withClient {
				s.Probes["secure_client_renego"] = client
			}
		case "secure_client_renego":
			if _, ok := s.Probes[id]; ok {
				continue // made by secure_renego's connection
			}
			err = ErrProbeUnsupported
		case "LOGJAM-common_primes":
			err = sc.logjamKey(ctx, s)
			if err == nil {
				continue // a fact for the model, not a verdict
			}
		default:
			err = ErrProbeUnsupported
		}
		if errors.Is(err, ErrProbeUnsupported) {
			unsupported = append(unsupported, id)
			continue
		}
		if err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		s.Probes[id] = v
	}
	if len(unsupported) > 0 {
		return fmt.Errorf("%w: %s", ErrProbeUnsupported, strings.Join(unsupported, ", "))
	}
	return nil
}

func (o HTTPOptions) withDefaults(t Target) HTTPOptions {
	if o.Path == "" {
		o.Path = "/"
	}
	if o.Host == "" {
		o.Host = t.SNI
	}
	if o.UserAgent == "" {
		o.UserAgent = DefaultUserAgent
	}
	return o
}

// quietGap ends a read once the server pauses: testssl.sh's sockread is a single read() after
// socksend_x's sleep, so it gets what the server sent by then.
const quietGap = 300 * time.Millisecond

// readChunk is socksend_x's sleep followed by sockread: what the server sends next, at most max bytes. It
// waits up to wait for the first byte (testssl.sh's sleep plus its wait), then takes what follows without a
// pause of quietGap. timedOut: nothing came and the connection is still open (wait_kill killed dd).
func readChunk(c net.Conn, max int, wait time.Duration) (b []byte, timedOut bool) {
	buf := make([]byte, max)
	c.SetReadDeadline(time.Now().Add(wait))
	n, err := c.Read(buf)
	if n == 0 {
		var ne net.Error
		return nil, errors.As(err, &ne) && ne.Timeout()
	}
	b = append([]byte{}, buf[:n]...)
	for len(b) < max && err == nil {
		c.SetReadDeadline(time.Now().Add(quietGap))
		n, err = c.Read(buf[:max-len(b)])
		b = append(b, buf[:n]...)
	}
	return b, false
}

// dialTarget opens a connection to the target with the dialer's limits.
func (sc *Scan) dialTarget(ctx context.Context) (net.Conn, error) {
	c, err := sc.D.dial(ctx, sc.Target.Addr)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(sc.D.Timeout + 30*time.Second))
	return c, nil
}

// lowestTLS is the protocol the CCS and Heartbleed checks use: TLS 1.0, 1.1, 1.2 or SSLv3, the first one
// offered in that order.
func lowestTLS(s *model.Server) (model.Protocol, bool) {
	for _, p := range []model.Protocol{model.TLS10, model.TLS11, model.TLS12, model.SSLv3} {
		if s.Offers(p) {
			return p, true
		}
	}
	return 0, false
}

// ccsHello is run_ccs_injection's ClientHello, without the record header and the version.
var ccsSuites = []byte{
	0xc0, 0x13, 0xc0, 0x12, 0xc0, 0x11, 0xc0, 0x10, 0xc0, 0x0f, 0xc0, 0x0e, 0xc0, 0x0d, 0xc0, 0x0c,
	0xc0, 0x0b, 0xc0, 0x0a, 0xc0, 0x09, 0xc0, 0x08, 0xc0, 0x07, 0xc0, 0x06, 0xc0, 0x05, 0xc0, 0x04,
	0xc0, 0x03, 0xc0, 0x02, 0xc0, 0x01, 0x00, 0x39, 0x00, 0x38, 0x00, 0x37, 0x00, 0x36, 0x00, 0x35, 0x00, 0x34,
	0x00, 0x33, 0x00, 0x32, 0x00, 0x31, 0x00, 0x30, 0x00, 0x2f, 0x00, 0x16, 0x00, 0x15, 0x00, 0x14,
	0x00, 0x13, 0x00, 0x12, 0x00, 0x11, 0x00, 0x10, 0x00, 0x0f, 0x00, 0x0e, 0x00, 0x0d, 0x00, 0x0c,
	0x00, 0x0b, 0x00, 0x0a, 0x00, 0x09, 0x00, 0x08, 0x00, 0x07, 0x00, 0x06, 0x00, 0x05, 0x00, 0x04,
	0x00, 0x03, 0x00, 0x02, 0x00, 0x01,
}

var ccsRandom = []byte{
	0x53, 0x43, 0x5b, 0x90, 0x9d, 0x9b, 0x72, 0x0b, 0xbc, 0x0c, 0xbc, 0x2b, 0x92, 0xa8, 0x48, 0x97,
	0xcf, 0xbd, 0x39, 0x04, 0xcc, 0x16, 0x0b, 0x85, 0x03, 0x90, 0x9f, 0x77, 0x04, 0x33, 0xd4, 0xde,
}

func ccsClientHello(v uint16) []byte {
	b := []byte{0x16, 0x03, 0x01, 0x00, 0x93, 0x01, 0x00, 0x00, 0x8f, byte(v >> 8), byte(v)}
	b = append(b, ccsRandom...)
	b = append(b, 0x00, 0x00, 0x68)
	b = append(b, ccsSuites...)
	return append(b, 0x01, 0x00)
}

// readFlight reads the server's first flight: up to the ServerHelloDone, an alert, the end of the
// connection or the deadline.
func readFlight(c net.Conn, wait time.Duration) {
	c.SetReadDeadline(time.Now().Add(wait))
	r := &Reply{Alert: -1}
	readReply(c, r)
}

// ccs is run_ccs_injection: its hello at the lowest protocol, then a ChangeCipherSpec twice, each after the
// server's reaction to the one before; the reply to the second decides.
func (sc *Scan) ccs(ctx context.Context, s *model.Server) (model.Verdict, error) {
	p, ok := lowestTLS(s)
	if !ok {
		return model.Verdict{}, ErrProbeUnsupported // testssl.sh would make an s_client handshake to find one
	}
	v := wireVersion[p]
	c, err := sc.dialTarget(ctx)
	if err != nil {
		return model.Verdict{}, err
	}
	defer c.Close()
	if _, err := c.Write(ccsClientHello(v)); err != nil {
		return ccsVerdict(nil, false), nil
	}
	readFlight(c, 6*time.Second) // socksend_x sleeps 1 s, sockread waits up to 5 s
	ccsMsg := []byte{0x14, byte(v >> 8), byte(v), 0x00, 0x01, 0x01}
	c.Write(ccsMsg)
	readChunk(c, 4096, 6*time.Second) // sleep 1, CCS_MAX_WAITSOCK 5
	c.Write(ccsMsg)
	reply, timedOut := readChunk(c, 4096, 7*time.Second) // sleep 2, CCS_MAX_WAITSOCK 5
	return ccsVerdict(reply, timedOut), nil
}

// ccsProtocolLine and ccsOtherLine are the $LINENO of run_ccs_injection's "test failed, around line"
// findings (no TLS version in the alert, an unexpected reply), in upstream/testssl.sh.
const (
	ccsProtocolLine = 18089
	ccsOtherLine    = 18130
)

func ccsVerdict(reply []byte, timedOut bool) model.Verdict {
	hex := fmt.Sprintf("%X", reply)
	byte6 := ""
	if len(hex) >= 14 {
		byte6 = hex[12:14]
	}
	switch {
	case hex == "":
		if timedOut {
			return model.Verdict{Severity: "OK", Finding: "not vulnerable (timed out)"}
		}
		return model.Verdict{Severity: "OK", Finding: "not vulnerable"}
	case strings.HasPrefix(hex, "1503"):
		switch {
		case len(hex) < 6 || !strings.Contains("03|02|01|00", hex[4:6]):
			return model.Verdict{Severity: "DEBUG", Finding: fmt.Sprintf("test failed, around line %d, debug info (%s)", ccsProtocolLine, prefix(hex, 14))}
		case byte6 == "15":
			return model.Verdict{Severity: "CRITICAL", Finding: "VULNERABLE"}
		case byte6 == "0A" || byte6 == "28":
			return model.Verdict{Severity: "WARN", Finding: "probably not vulnerable but received 0x" + byte6 + " instead of 0x15"}
		case byte6 == "14":
			return model.Verdict{Severity: "CRITICAL", Finding: "likely VULNERABLE"}
		default:
			return model.Verdict{Severity: "CRITICAL", Finding: "likely VULNERABLE with " + byte6}
		}
	case len(byte6) == 2 && hex[2:4] != "03":
		return model.Verdict{Severity: "DEBUG", Finding: "test failed, probably read buffer too small (" + prefix(hex, 14) + ")"}
	default:
		return model.Verdict{Severity: "DEBUG", Finding: fmt.Sprintf("test failed, around line %d, debug info (%s,%s)", ccsOtherLine, prefix(hex, 12), byte6)}
	}
}

func prefix(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// heartbleed is run_heartbleed: testssl.sh's own hello at the lowest protocol (tls_sockets, keeping the
// connection), then a heartbeat request claiming 16 KiB of payload before the handshake is finished.
func (sc *Scan) heartbleed(ctx context.Context, s *model.Server) (model.Verdict, error) {
	p, ok := lowestTLS(s)
	if !ok {
		return model.Verdict{}, ErrProbeUnsupported
	}
	tlsDataLists()
	list := tlsCiphers
	if p == model.TLS12 {
		list = tls12Ciphers
	}
	c, err := sc.dialTarget(ctx)
	if err != nil {
		return model.Verdict{}, err
	}
	defer c.Close()
	h := Hello{Version: versionByte[p], Ciphers: list, Mode: "ephemeralkey", SNI: sc.Target.SNI}
	if _, err := c.Write(h.Record()); err != nil {
		return model.Verdict{Severity: "OK", Finding: "not vulnerable"}, nil
	}
	readFlight(c, 5*time.Second)
	v := wireVersion[p]
	c.Write([]byte{0x18, byte(v >> 8), byte(v), 0x00, 0x03, 0x01, 0x40, 0x00})
	reply, timedOut := readChunk(c, 16384, 9*time.Second) // sleep 1, HEARTBLEED_MAX_WAITSOCK 8
	if timedOut {
		return model.Verdict{Severity: "OK", Finding: "not vulnerable , timed out"}, nil
	}
	// hexdump prints 16 bytes a line: more than one line and a heartbeat record
	if len(reply) > 16 && reply[0] == 0x18 && reply[1] == 0x03 {
		return model.Verdict{Severity: "CRITICAL", Finding: "VULNERABLE"}, nil
	}
	return model.Verdict{Severity: "OK", Finding: "not vulnerable"}, nil
}

// tls12CipherList is the TLS12_CIPHER testssl.sh's tests use: determine_optimal_sockets_params replaces it
// with the second or third list when the server accepted none of the first.
func tls12CipherList(s *model.Server) []uint16 {
	tlsDataLists()
	accepts := func(list []uint16) bool {
		in := map[string]bool{}
		for _, c := range list {
			in[ciphers.CodeOf([]byte{byte(c >> 8), byte(c)})] = true
		}
		for _, c := range s.Ciphers {
			if c.Protocol != model.SSLv2 && c.Protocol <= model.TLS12 && in[c.Code] {
				return true
			}
		}
		return false
	}
	for _, l := range [][]uint16{tls12Ciphers, tls12Ciphers2nd, tls12Ciphers3rd} {
		if accepts(l) {
			return l
		}
	}
	return tls12Ciphers
}

// crime is run_crime: s_client offering zlib with an OpenSSL that has it (1.0.2-bad), else testssl.sh's own
// TLS 1.2 hello offering compression (3.5.9); the compression method of the ServerHello decides.
func (sc *Scan) crime(ctx context.Context, s *model.Server) (model.Verdict, error) {
	var h ClientHello = Hello{Version: VersionTLS12, Ciphers: tls12CipherList(s), Compression: true, SNI: sc.Target.SNI}
	if sc.ossl().Zlib {
		// HAS_ZLIB: s_client -comp, which s_client_options drops without HAS_COMP, adding no -no_comp: the
		// default hello, offering zlib
		ph := sc.plainHello()
		ph.Compress = true
		h = ph
	}
	r, err := sc.send(ctx, h)
	if err != nil {
		return model.Verdict{}, err
	}
	http := s.Service == "HTTP" || s.ClientAuthRequired
	switch {
	case !r.OK():
		return model.Verdict{Severity: "WARN", Finding: "Check failed, couldn't connect"}, nil
	case r.Compression == 0 && !http:
		return model.Verdict{Severity: "OK", Finding: "not vulnerable (not using HTTP anyway)"}, nil
	case r.Compression == 0:
		return model.Verdict{Severity: "OK", Finding: "not vulnerable"}, nil
	case http:
		return model.Verdict{Severity: "HIGH", Finding: "VULNERABLE"}, nil
	default:
		return model.Verdict{Severity: "MEDIUM", Finding: "VULNERABLE, but not using HTTP. Probably no exploit known"}, nil
	}
}

// fallback is the handshake of run_tls_fallback_scsv: `s_client -fallback_scsv` with the protocols above
// the one below the highest offered disabled. 1.0.2-bad offers its default suites and can do SSLv3; 3.5.9
// offers all suites but has no SSLv3, for which testssl.sh sends its own hello.
func (sc *Scan) fallback(ctx context.Context, s *model.Server) (model.Verdict, error) {
	_, low := fallbackLow(s)
	var h OpenSSLHello
	switch {
	case !sc.ossl().TLS13 && (low == model.TLS11 || low == model.TLS10 || low == model.SSLv3):
		h = sc.plainHello()
		h.Version = versionByte[low]
	case low == model.TLS11 || low == model.TLS10:
		h = sc.plainHello()
		h.Version, h.TLS13 = versionByte[low], nil
	default:
		return model.Verdict{}, ErrProbeUnsupported
	}
	h.FallbackSCSV = true
	r, err := sc.send(ctx, h)
	if err != nil {
		return model.Verdict{}, err
	}
	return fallbackVerdict(r, sc.ossl()), nil
}

// fallbackVerdict reads s_client's output as run_tls_fallback_scsv does: a certificate means the server
// went along. The vulns package adds the POODLE part.
func fallbackVerdict(r *Reply, b *ossl.Build) model.Verdict {
	switch {
	case len(r.Certs) > 0:
		return model.Verdict{Severity: "MEDIUM", Finding: "NOT supported"}
	case r.Alert == 86: // inappropriate_fallback
		return model.Verdict{Severity: "OK", Finding: "supported"}
	case r.Alert == 40: // handshake_failure
		return model.Verdict{Severity: "OK", Finding: "Probably oK"}
	case !b.TLS13:
		// 1.0.2 runs the handshake from ssl23_write, which adds "ssl handshake failure" to any failure
		return model.Verdict{Severity: "MEDIUM", Finding: "some unexpected 'handshake failure' instead of 'inappropriate fallback' (likely: warning)"}
	default:
		// 3.x has no such line; testssl.sh's text names its random TEMPDIR
		return model.Verdict{Severity: "WARN", Finding: "Check failed, unexpected result, run testssl.sh -Z --debug=1 and look at /tmp/testssl.XXXXXX/*tls_fallback_scsv.txt"}
	}
}

// fallbackLow is fallbackProtocols of the vulns package: the highest protocol up to TLS 1.2 and the next
// lower one offered.
func fallbackLow(s *model.Server) (high, low model.Protocol) {
	order := []model.Protocol{model.TLS12, model.TLS11, model.TLS10, model.SSLv3}
	for i, p := range order {
		if !s.Offers(p) {
			continue
		}
		for _, q := range order[i+1:] {
			if s.Offers(q) {
				return p, q
			}
		}
		return p, 0
	}
	return 0, 0
}

// opossum is run_opossum through http_head_printf: port 80 of the host name. A connection that takes more
// than HEADER_MAXSLEEP is given up without a result, which testssl.sh reports as not vulnerable; one that
// fails is "connection to port 80 failed". Otherwise a HEAD request asking to upgrade to TLS, read line by
// line until a line takes more than 4 s.
func (sc *Scan) opossum(ctx context.Context, o HTTPOptions) (model.Verdict, error) {
	notVulnerable := model.Verdict{Severity: "OK", Finding: "not vulnerable"}
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c, err := sc.D.dial(dctx, net.JoinHostPort(o.Host, "80"))
	if err != nil {
		var ne net.Error
		if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout() {
			return notVulnerable, nil
		}
		if ctx.Err() != nil {
			return model.Verdict{}, ctx.Err()
		}
		return model.Verdict{Severity: "OK", Finding: "connection to port 80 failed"}, nil
	}
	defer c.Close()
	c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	req := "HEAD " + o.Path + " HTTP/1.1\r\nUser-Agent: " + o.UserAgent + "\r\nHost: " + o.Host +
		"\r\nAccept: */*\r\nUpgrade: TLS/1.0\r\n\r\n"
	if _, err := c.Write([]byte(req)); err != nil {
		return notVulnerable, nil
	}
	var resp strings.Builder
	br := bufio.NewReader(c)
	for {
		c.SetReadDeadline(time.Now().Add(4 * time.Second))
		line, err := br.ReadString('\n')
		if err != nil {
			break // `read` fails on a last line without newline, which is dropped
		}
		resp.WriteString(line)
	}
	if strings.Contains(resp.String(), "Upgrade: TLS") {
		return model.Verdict{Severity: "CRITICAL", Finding: "VULNERABLE"}, nil
	}
	return notVulnerable, nil
}

// breach is run_breach: a GET accepting gzip, deflate, compress and br, and when the answer is compressed,
// one more for each of the other encodings.
func (sc *Scan) breach(ctx context.Context, o HTTPOptions) (model.Verdict, error) {
	referer := "https://google.com/"
	if strings.Contains(o.Host, "google") {
		referer = "https://yandex.ru/"
	}
	disclaimer := " - only supplied '" + o.Path + "' tested" // fileout's quotes
	get := func(enc string) (string, error) {
		req := "GET " + o.Path + " HTTP/1.1\r\nHost: " + o.Host + "\r\nUser-Agent: " + o.UserAgent + "\r\nReferer: " +
			referer + "\r\nConnection: Close\r\nAccept-encoding: " + enc + "\r\nAccept: */*\r\n\r\n"
		r, err := sc.httpExchange(ctx, []byte(req))
		if err != nil {
			return "", err
		}
		if err := httpUnsupported(r); err != nil {
			return "", fmt.Errorf("%w: %v", ErrProbeUnsupported, err)
		}
		return breachHelper(r.App), nil
	}
	compressions := "gzip deflate compress br"
	detected, err := get(strings.ReplaceAll(compressions, " ", ","))
	if err != nil {
		return model.Verdict{}, err
	}
	switch detected {
	case "warn_stalled":
		return model.Verdict{Severity: "WARN", Finding: "Test failed as first HTTP request stalled and was terminated"}, nil
	case "no_compression":
		return model.Verdict{Severity: "OK", Finding: "not vulnerable, no gzip/deflate/compress/br HTTP compression " + disclaimer}, nil
	}
	has := []string{detected + ":yes"}
	compressions = strings.ReplaceAll(compressions, detected, "")
	for _, c := range strings.Fields(compressions) {
		d, err := get(c)
		switch {
		case err != nil:
			return model.Verdict{}, err
		case strings.HasPrefix(d, "warn_"):
			has = append(has, c+":"+compressions)
		case strings.Contains(d, "no_compression"):
			has = append(has, c+":no")
		default:
			has = append(has, c+":yes")
		}
	}
	all := strings.Join(has, " ")
	if strings.Contains(all, "warn") {
		if strings.Contains(all, "warn_empty") {
			return model.Verdict{Severity: "WARN", Finding: "Test failed as HTTP response was empty, debug: " + all}, nil
		}
		return model.Verdict{Severity: "WARN", Finding: "Test failed as HTTP request stalled and was terminated"}, nil
	}
	var found []string
	for _, c := range strings.Fields(all) {
		if strings.Contains(c, "yes") {
			found = append(found, c[:strings.LastIndex(c, ":")])
		}
	}
	return model.Verdict{Severity: "MEDIUM", Finding: "potentially VULNERABLE, " + strings.Join(found, " ") +
		" HTTP compression detected " + disclaimer}, nil
}

// breachHelper is sub_breach_helper: the Content-Encoding of what s_client printed, "no_compression"
// without one, or a warning when it printed nothing: "warn_stalled" when s_client ended by itself (sic),
// "warn_killed" when wait_kill ended it.
func breachHelper(app *AppData) string {
	if app == nil || len(app.Data) == 0 {
		if app != nil && app.TimedOut {
			return "warn_killed"
		}
		return "warn_stalled"
	}
	var lines []string
	for _, l := range strings.Split(string(app.Data), "\n") {
		if len(l) >= 17 && strings.EqualFold(l[:17], "Content-Encoding:") {
			lines = append(lines, l)
		}
	}
	v := strings.NewReplacer("\n", "", "\r", "").Replace(strings.Join(lines, "\n"))
	if i := strings.Index(v, ":"); i >= 0 {
		v = v[i+1:]
	}
	v = strings.ReplaceAll(v, " ", "")
	if v == "" {
		return "no_compression"
	}
	return v
}

// logjamAllDH is all_dh_ciphers of run_logjam, with the renegotiation SCSV.
var logjamAllDH = []uint16{0xcc15, 0x00b3, 0x0091, 0xc097, 0x00a3, 0x009f, 0xccaa, 0xc0a3, 0xc09f, 0x006b,
	0x006a, 0x0039, 0x0038, 0x00c4, 0x00c3, 0x0088, 0x0087, 0x00a7, 0x006d, 0x003a, 0x00c5, 0x0089, 0x00ab,
	0xccad, 0xc0a7, 0xc043, 0xc045, 0xc047, 0xc053, 0xc057, 0xc05b, 0xc067, 0xc06d, 0xc07d, 0xc081, 0xc085,
	0xc091, 0x00a2, 0x009e, 0xc0a2, 0xc09e, 0x00aa, 0xc0a6, 0x0067, 0x0040, 0x0033, 0x0032, 0x00be, 0x00bd,
	0x009a, 0x0099, 0x0045, 0x0044, 0x00a6, 0x006c, 0x0034, 0x00bf, 0x009b, 0x0046, 0x00b2, 0x0090, 0xc096,
	0xc042, 0xc044, 0xc046, 0xc052, 0xc056, 0xc05a, 0xc066, 0xc06c, 0xc07c, 0xc080, 0xc084, 0xc090, 0x0066,
	0x0018, 0x008e, 0x0016, 0x0013, 0x001b, 0x008f, 0x0063, 0x0015, 0x0012, 0x001a, 0x0065, 0x0014, 0x0011,
	0x0019, 0x0017, 0x00b5, 0x00b4, 0x002d, SCSVRenegotiation}

// logjamKey is run_logjam's handshake with all DH ciphers when run_fs found no TLS 1.2 DH group: the group
// of the server's key, by its prime (get_common_prime). No key leaves DHGroupTLS12 empty (subret 3).
func (sc *Scan) logjamKey(ctx context.Context, s *model.Server) error {
	r, err := sc.send(ctx, Hello{Version: VersionTLS12, Ciphers: logjamAllDH, Mode: "ephemeralkey", SNI: sc.Target.SNI})
	if err != nil {
		return err
	}
	if r.OK() && len(r.DHPrime) > 0 {
		s.DHGroupTLS12 = commonPrime(r.DHPrime)
		s.DHGroupTLS12Bits = new(big.Int).SetBytes(r.DHPrime).BitLen()
	}
	return nil
}
