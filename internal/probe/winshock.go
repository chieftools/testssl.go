// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/chieftools/testssl.go/internal/model"
)

// winshockWait bounds the request, which curl makes without a timeout.
const winshockWait = 10 * time.Second

// winshock is run_winshock's look past http.sys: `curl -s -A "$UA" -o file $NODE`, so plain HTTP to port
// 80 of the host name, by DNS. curl writes only the body to the file, where testssl.sh then greps for a
// Server: line; a page that has none (all of them, in practice) is "not vulnerable".
func (sc *Scan) winshock(ctx context.Context, o HTTPOptions) (model.Verdict, error) {
	return winshockVerdict(sc.httpBody(ctx, o.Host, o.UserAgent)), nil
}

// httpBody is what curl saves of http://host/: the body of the first answer, nil when there is none.
func (sc *Scan) httpBody(ctx context.Context, host, userAgent string) []byte {
	ctx, cancel := context.WithTimeout(ctx, winshockWait)
	defer cancel()
	client := &http.Client{
		Transport: &http.Transport{
			DialContext:        func(ctx context.Context, _, addr string) (net.Conn, error) { return sc.D.dial(ctx, addr) },
			DisableCompression: true, // curl asks for no encoding without --compressed
			DisableKeepAlives:  true,
			Proxy:              nil,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+host+"/", nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "*/*")
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return body
}

var (
	winshockIIS85 = regexp.MustCompile(`Microsoft-IIS/8.5`)
	winshockIIS80 = regexp.MustCompile(`Microsoft-IIS/8.0`)
)

// winshockVerdict greps the saved page for Server: lines (grep -Eai '^Server:') and matches them as
// run_winshock does.
func winshockVerdict(body []byte) model.Verdict {
	var lines []string
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		if l := sc.Text(); len(l) >= 7 && strings.EqualFold(l[:7], "server:") {
			lines = append(lines, l)
		}
	}
	banner := strings.Join(lines, "\n")
	const patches = "  - check patches locally to confirm"
	switch {
	case winshockIIS85.MatchString(banner):
		return model.Verdict{Severity: "CRITICAL", Finding: "probably vulnerable (NOT OK)" + patches}
	case winshockIIS80.MatchString(banner):
		return model.Verdict{Severity: "CRITICAL", Finding: "likely vulnerable (NOT OK)" + patches}
	}
	return model.Verdict{Severity: "OK", Finding: "not vulnerable"}
}
