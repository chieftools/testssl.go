// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

// Package headers derives the headerResponse section of testssl.sh's report, and the service it detects,
// from the answer to its HTTP request (model.HTTPResponse).
//
// testssl.sh works on the answer as a file, with grep, sed and awk: BusyBox 1.37 in Cert Chief's image. The
// functions here follow those tools line by line, quirks included, so the same bytes give the same report.
package headers

import (
	"regexp"
	"strconv"
	"strings"

	"go.chief.tools/testssl.go/internal/model"
	"go.chief.tools/testssl.go/internal/report"
)

// Options are the command line settings that matter here.
type Options struct {
	// AssumeHTTP is --assume-http, which Cert Chief passes.
	AssumeHTTP bool
}

// hstsMin and hpkpMin are HSTS_MIN and HPKP_MIN in seconds.
const (
	hstsMin = 180 * 86400
	hpkpMin = 30 * 86400
)

// maxHeaderFail is MAX_HEADER_FAIL.
const maxHeaderFail = 2

// Sanitize is sanitze_http_header: the lines up to the first empty line or the first line of one character
// that isn't a letter, digit or underscore (the "\r" that ends the headers), without control characters
// other than CR and LF, and without lines that start with '<' or '{' after spaces (a body).
func Sanitize(raw []byte) string {
	text := string(raw)
	var out strings.Builder
	for text != "" {
		line, rest, found := strings.Cut(text, "\n")
		text = rest
		quit := line == "" || len(line) == 1 && !isWordByte(line[0])
		line = strings.Map(func(r rune) rune {
			if r < 0x20 && r != '\r' {
				return -1
			}
			return r
		}, line)
		if t := strings.TrimLeft(line, " "); !strings.HasPrefix(t, "<") && !strings.HasPrefix(t, "{") {
			out.WriteString(line)
			if found {
				out.WriteByte('\n') // sed keeps a missing newline at the end missing
			}
		}
		if quit || !found {
			break
		}
	}
	return out.String()
}

func isWordByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_'
}

// lines splits a file into its lines, as grep and awk see them.
func lines(file string) []string {
	if file == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(file, "\n"), "\n")
}

// grep returns the lines matching re.
func grep(file string, re *regexp.Regexp) []string {
	var out []string
	for _, l := range lines(file) {
		if re.MatchString(l) {
			out = append(out, l)
		}
	}
	return out
}

// head is `head`: the first 10 lines.
func head(file string) string {
	l := lines(file)
	if len(l) > 10 {
		l = l[:10]
	}
	return strings.Join(l, "\n")
}

// stripLF is strip_lf: no LF, no CR.
func stripLF(s string) string {
	return strings.NewReplacer("\n", "", "\r", "").Replace(s)
}

// stripLeadingSpace and stripTrailingSpace are testssl.sh's, with [[:space:]].
func stripLeadingSpace(s string) string  { return strings.TrimLeft(s, " \t\n\r\v\f") }
func stripTrailingSpace(s string) string { return strings.TrimRight(s, " \t\n\r\v\f") }

// readLine is what `read line` (without -r, default IFS) makes of a line: backslashes escape the next
// character and are dropped, leading and trailing blanks go.
func readLine(l string) string {
	var b strings.Builder
	for i := 0; i < len(l); i++ {
		if l[i] == '\\' && i+1 < len(l) {
			i++
		} else if l[i] == '\\' {
			continue
		}
		b.WriteByte(l[i])
	}
	return strings.Trim(b.String(), " \t\n")
}

var (
	reServiceHTTP  = regexp.MustCompile(`^HTTP/`)
	reServiceSMTP  = regexp.MustCompile(`\b(?:SMTP|ESMTP|Exim|IdeaSmtpServer|Kerio Connect|Postfix)\b`)
	reServicePOP   = regexp.MustCompile(`\b(?:POP|POP3|Gpop|OK Dovecot)\b`)
	reServiceIMAP  = regexp.MustCompile(`(?i)\b(?:IMAP|IMAP4|Cyrus IMAP4IMAP4rev1|IMAP4rev1|Gimap)\b`)
	reServiceXMPP  = regexp.MustCompile(`(?i)jabber|xmpp`)
	reServiceNNTP  = regexp.MustCompile(`\b(?:Jive News|InterNetNews|NNRP|INN|Kerio Connect|NNTP Service|Kerio MailServer|NNTP server)\b`)
	reServiceMongo = regexp.MustCompile(`\byou are trying to access MongoDB over HTTP\b`)
)

// Service is service_detection's verdict on the first ten lines of the answer: "HTTP", "SMTP", "POP",
// "IMAP", "FTP", "XMPP", "NNTP", "MongoDB" or "".
func Service(resp *model.HTTPResponse) string {
	if resp == nil {
		return ""
	}
	raw := resp.Raw
	if resp.OwnService {
		raw = resp.Service
	}
	h := head(Sanitize(raw))
	matchAny := func(re *regexp.Regexp) bool {
		for _, l := range lines(h) {
			if re.MatchString(l) {
				return true
			}
		}
		return false
	}
	svc := ""
	switch {
	case matchAny(reServiceHTTP):
		svc = "HTTP"
	case matchAny(reServiceSMTP):
		svc = "SMTP"
	case matchAny(reServicePOP):
		svc = "POP"
	case matchAny(reServiceIMAP):
		svc = "IMAP"
	case strings.Contains(h, "FTP"):
		svc = "FTP"
	case matchAny(reServiceXMPP):
		svc = "XMPP"
	case matchAny(reServiceNNTP):
		svc = "NNTP"
	}
	if svc == "HTTP" && matchAny(reServiceMongo) {
		svc = "MongoDB"
	}
	return svc
}

// ServiceFinding is the "service" finding and the SERVICE the scan continues with ("HTTP" means the
// headerResponse section runs).
func ServiceFinding(s *model.Server, opt Options) (f report.Finding, service string) {
	if s.ClientAuth == "required" {
		return finding("service", "INFO", "certificate-based authentication without providing client certificate and private key  => skipping all HTTP checks"), ""
	}
	service = Service(s.HTTP)
	switch service {
	case "HTTP":
		return finding("service", "INFO", "HTTP"), service
	case "IMAP", "POP", "SMTP", "NNTP", "MongoDB":
		return finding("service", "INFO", service+", thus skipping HTTP specific checks"), service
	}
	if opt.AssumeHTTP {
		return finding("service", "DEBUG", "Couldn't determine service -- ASSUME_HTTP set"), "HTTP"
	}
	return finding("service", "DEBUG", "Couldn't determine service, skipping all HTTP checks"), service
}

// finding applies fileout's cleanup: double quotes become single quotes, newlines spaces, CRs go, and so
// do leading and trailing blanks.
func finding(id, sev, text string) report.Finding {
	text = strings.ReplaceAll(text, `"`, "'")
	text = strings.TrimSuffix(strings.ReplaceAll(text, "\n", " "), " ")
	text = stripLeadingSpace(stripTrailingSpace(strings.ReplaceAll(text, "\r", "")))
	return report.Finding{ID: id, Severity: sev, Finding: text}
}

// state is what the run_* functions share: the header file and the globals run_http_header sets.
type state struct {
	s        *model.Server
	resp     *model.HTTPResponse
	path     string
	file     string // HEADERFILE
	fails    int    // NR_HEADER_FAIL
	status   string // HTTP_STATUS_CODE
	httpTime string // HTTP_TIME
	httpAge  string // HTTP_AGE
	out      []report.Finding

	hsts      model.HSTSWarning
	hpkpCap   bool
	gaveUp    bool // run_http_header returned 1 for good: every later check is skipped
	requested int  // how often run_http_header sent the request
}

func (st *state) add(id, sev, text string) { st.out = append(st.out, finding(id, sev, text)) }

// Result is everything the section says, for the report and for the rating and vulnerability checks.
type Result struct {
	Findings []report.Finding
	// HSTS is the grade warning of run_hsts; HPKPCap the grade cap of run_hpkp.
	HSTS    model.HSTSWarning
	HPKPCap bool
	// Headers: the header file has content. ServerLine is its Server line ("Server: nginx"), if any.
	Headers    bool
	ServerLine string
}

// Derive runs the HTTP checks of a default scan in testssl.sh's order: run_http_header, run_http_date,
// run_hsts, run_hpkp, run_server_banner, run_appl_banner, run_cookie_flags, run_security_headers and
// run_rp_banner. Nothing when the service isn't HTTP.
func Derive(s *model.Server, opt Options) Result {
	_, service := ServiceFinding(s, opt)
	if service != "HTTP" || s.HTTP == nil {
		return Result{HSTS: model.HSTSOK}
	}
	st := &state{s: s, resp: s.HTTP, path: s.HTTP.Path, hsts: model.HSTSOK}
	if st.path == "" {
		st.path = "/"
	}
	st.runHTTPHeader()
	if st.need() {
		st.runHTTPDate()
	}
	if st.need() {
		st.runHSTS()
	}
	if st.need() {
		st.runHPKP()
	}
	if st.need() {
		st.runServerBanner()
	}
	if st.need() {
		st.runApplBanner()
	}
	if st.need() {
		st.runCookieFlags()
	}
	if st.need() {
		st.runSecurityHeaders()
	}
	if st.need() {
		st.runRPBanner()
	}
	res := Result{Findings: st.out, HSTS: st.hsts, HPKPCap: st.hpkpCap, Headers: st.file != ""}
	for _, l := range lines(st.file) {
		if reServerLine.MatchString(l) && grepWord(l, reServerLine) {
			res.ServerLine = stripLF(l)
			break
		}
	}
	return res
}

// Findings is the headerResponse section.
func Findings(s *model.Server, opt Options) []report.Finding { return Derive(s, opt).Findings }

// Facts sets the model facts other sections take from the HTTP checks.
func Facts(s *model.Server, opt Options) {
	_, s.Service = ServiceFinding(s, opt)
	r := Derive(s, opt)
	s.HSTS, s.HPKPProblem, s.HTTPHeaders, s.HTTPServer = r.HSTS, r.HPKPCap, r.Headers, r.ServerLine
}

// need is the `[[ ! -s $HEADERFILE ]] && run_http_header || return 1` at the start of each check: with an
// empty header file the request is sent again. testssl.go has one answer, so the retry gets the same.
func (st *state) need() bool {
	if st.file != "" {
		return true
	}
	if st.gaveUp {
		return false
	}
	return st.runHTTPHeader()
}

var (
	reDate        = regexp.MustCompile(`^date:|^Date:`)
	reAge         = regexp.MustCompile(`^[aA][gG][eE]: `)
	reHTTPLine    = regexp.MustCompile(`^HTTP/`)
	reFailedReply = regexp.MustCompile(`(?i)XML|HTML|DOCTYPE|HTTP|Connection`)
	reDigits      = regexp.MustCompile(`^[0-9]+$`)
)

// missingCurves is what run_http_header blames an empty answer on, the second time: X25519 or X448 that the
// server offers (CURVES_OFFERED, run_fs's ECDHE curves) and testssl.sh's OpenSSL can't use, as " due to
// missing X25519 curve"; "" for anything else.
func (st *state) missingCurves() string {
	b := st.s.OpenSSL.Or()
	curves := strings.Join(st.s.ECDHECurves, " ")
	switch {
	case curves == "X448" && !b.X448:
		return " due to missing X448 curve"
	case curves == "X25519" && !b.X25519:
		return " due to missing X25519 curve"
	case strings.Contains(curves, "X25519") && strings.Contains(curves, "X448") && !b.X25519 && !b.X448:
		return " due to missing X25519/X448 curves"
	}
	return ""
}

// runHTTPHeader is run_http_header; false is its return 1.
func (st *state) runHTTPHeader() bool {
	if st.fails >= maxHeaderFail {
		st.gaveUp = true
		return false
	}
	st.requested++
	st.file = Sanitize(st.resp.Raw)
	if st.resp.Slept != 0 && !reFailedReply.MatchString(st.file) {
		st.add("HTTP_status_code", "WARN", "HTTP header request failed")
		st.fails++
	}
	st.httpTime = strings.Join(awkFields(grep(st.file, reDate), ": ", 2), "\n")
	st.httpAge = strings.Join(awkFields(grep(st.file, reAge), ": ", 2), "\n")
	if st.file == "" {
		st.fails++
		if st.fails >= maxHeaderFail {
			st.add("scanProblem", "WARN", "HTTP header was repeatedly zero"+st.missingCurves()+".")
			st.gaveUp = true
			return false
		}
		st.add("HTTP_status_code", "WARN", "HTTP header reply empty")
	}
	if st.httpAge != "" {
		st.httpAge = stripLF(st.httpAge)
	}
	if st.httpTime != "" {
		st.httpTime = stripLF(st.httpTime)
	}
	if st.httpAge != "" && !reDigits.MatchString(st.httpAge) {
		st.httpAge = "NaN"
	}
	httpLines := grep(st.file, reHTTPLine)
	st.status = strings.Join(awkDefaultFields(httpLines, 2), "\n")
	msg := ""
	if st.status != "" {
		msg = stripLF(strings.Join(awkFields(httpLines, st.status, 2), "\n"))
	}
	text := st.status + msg + ` ("` + st.path + `")`
	switch st.status {
	case "301", "302", "307", "308":
		var loc []string
		for _, l := range lines(st.file) {
			if strings.HasPrefix(l, "Location") {
				loc = append(loc, strings.Replace(l, "Location: ", "", 1))
			}
		}
		redirect := stripLF(strings.Join(loc, "\n"))
		if strings.Contains(redirect, "http://") {
			st.add("insecure_redirect", "HIGH", `Redirect to insecure URL: "`+redirect+`"`)
		}
		st.add("HTTP_status_code", "INFO", text)
	case "200", "204", "403", "405", "404":
		st.add("HTTP_status_code", "INFO", text)
	case "206":
		st.add("HTTP_status_code", "INFO", text+" -- WHAT?")
	case "400":
		st.add("HTTP_status_code", "INFO", text+" -- better try another URL")
	case "401":
		var auth []string
		for _, l := range lines(st.file) {
			if strings.HasPrefix(l, "WWW-Authenticate") {
				auth = append(auth, l)
			}
		}
		st.add("HTTP_status_code", "INFO", text+" -- "+strings.Join(auth, "\n"))
	case "":
		st.add("HTTP_status_code", "WARN", "No HTTP status code")
		return false
	default:
		st.add("HTTP_status_code", "WARN", "Unexpected "+st.status+msg+` @ "`+st.path+`"`)
	}
	return true
}

// awkFields is `awk -F'sep' '{ print $n }'` for each line: BusyBox awk takes a separator of more than one
// character as an extended regular expression, a single character literally.
func awkFields(ls []string, sep string, n int) []string {
	var re *regexp.Regexp
	if len(sep) > 1 {
		var err error
		if re, err = regexp.Compile(sep); err != nil {
			re = regexp.MustCompile(regexp.QuoteMeta(sep))
		}
	} else {
		re = regexp.MustCompile(regexp.QuoteMeta(sep))
	}
	var out []string
	for _, l := range ls {
		f := re.Split(l, -1)
		if n-1 < len(f) {
			out = append(out, f[n-1])
		} else {
			out = append(out, "")
		}
	}
	return out
}

// awkDefaultFields is `awk '{ print $n }'`: fields separated by blanks.
func awkDefaultFields(ls []string, n int) []string {
	var out []string
	for _, l := range ls {
		f := strings.FieldsFunc(l, func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' })
		if n-1 < len(f) {
			out = append(out, f[n-1])
		} else {
			out = append(out, "")
		}
	}
	return out
}

var (
	octet       = `(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])`
	reIPv4      = regexp.MustCompile(octet + `\.` + octet + `\.` + octet + `\.` + octet)
	reIPv4Skip  = regexp.MustCompile(`(?i)pagespeed|page-speed|^Content-Security-Policy|^MicrosoftSharePointTeamServices|^X-OWA-Version|^Location|^Server: `)
	monthsShort = map[string]int{"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6, "jul": 7, "aug": 8,
		"sep": 9, "oct": 10, "nov": 11, "dec": 12}
)

// runHTTPDate is run_http_date, with match_ipv4_httpheader.
func (st *state) runHTTPDate() {
	if st.s.ClientAuth == "required" {
		return
	}
	if st.httpTime != "" {
		epoch, ok := parseDate(st.httpTime)
		st.httpTime = ""
		if ok {
			st.httpTime = strconv.FormatInt(epoch, 10)
		}
		age := int64(0)
		if st.httpAge != "NaN" {
			age, _ = strconv.ParseInt(st.httpAge, 10, 64)
		}
		diff := strconv.FormatInt(epoch+age-st.resp.Now, 10)
		if !strings.HasPrefix(diff, "-") && diff != "0" {
			diff = "+" + diff
		}
		if st.resp.Slept != 0 {
			diff += " (± 1.5)"
		}
		st.add("HTTP_clock_skew", "INFO", diff+" seconds from localtime")
		if st.httpTime != "" {
			st.add("HTTP_headerTime", "INFO", st.httpTime)
		}
		if st.httpAge != "" {
			if st.httpAge == "NaN" {
				st.add("HTTP_headerAge", "LOW", "NaN was not a non-negative integer, see RFC 7234, sec 1.2.1.")
			} else {
				st.add("HTTP_headerAge", "INFO", st.httpAge+" seconds")
			}
		}
	} else {
		st.add("HTTP_clock_skew", "INFO", "Got no HTTP time, maybe try different URL?")
	}
	// match_ipv4_httpheader
	var kept []string
	for _, l := range lines(st.file) {
		if !reIPv4Skip.MatchString(l) {
			kept = append(kept, l)
		}
	}
	if !reIPv4.MatchString(strings.Join(kept, "\n")) {
		return
	}
	msg := "(check if it's your IP address or e.g. a cluster IP)"
	for _, l := range kept {
		l = readLine(l)
		if !reIPv4.MatchString(l) {
			continue
		}
		st.addCWE("ipv4_in_header", "MEDIUM", stripLF(l)+" "+msg, "CWE-212")
		msg = ""
	}
}

// parseDate is `LC_ALL=C TZ=GMT date -d "$HTTP_TIME" +%s` with GNU date, for the date formats HTTP allows
// (RFC 1123, RFC 850, asctime) with an optional weekday (GNU date ignores it), and a zone name from GNU
// date's table or a numeric offset (none: GMT). false where date fails.
func parseDate(s string) (int64, bool) {
	s = reWeekday.ReplaceAllString(strings.TrimSpace(s), "")
	var y, mon, d, hh, mm, ss, zone string
	switch {
	case reDMY.MatchString(s):
		m := reDMY.FindStringSubmatch(s)
		d, mon, y, hh, mm, ss, zone = m[1], m[2], m[3], m[4], m[5], m[6], m[7]
	case reRFC850.MatchString(s):
		m := reRFC850.FindStringSubmatch(s)
		yy, _ := strconv.Atoi(m[3])
		// GNU date: two-digit years 69-99 are 19xx, 00-68 20xx
		if yy < 69 {
			yy += 2000
		} else {
			yy += 1900
		}
		d, mon, y, hh, mm, ss, zone = m[1], m[2], strconv.Itoa(yy), m[4], m[5], m[6], m[7]
	case reAsctime.MatchString(s):
		m := reAsctime.FindStringSubmatch(s)
		mon, d, hh, mm, ss, y, zone = m[1], m[2], m[3], m[4], m[5], m[6], m[7]
	default:
		return 0, false
	}
	t, ok := civil(y, mon, d, hh, mm, ss)
	if !ok {
		return 0, false
	}
	off, known := zoneOffset(zone)
	if !known {
		return 0, false
	}
	return t - off, true
}

var (
	reWeekday = regexp.MustCompile(`^[A-Za-z]+,? +`)
	zoneRe    = ` *([A-Za-z]+|[+-]\d{4})?$`
	reDMY     = regexp.MustCompile(`^(\d{1,2}) ([A-Za-z]{3}) (\d{4}) (\d{1,2}):(\d{2}):(\d{2})` + zoneRe)
	reRFC850  = regexp.MustCompile(`^(\d{1,2})-([A-Za-z]{3})-(\d{2}) (\d{1,2}):(\d{2}):(\d{2})` + zoneRe)
	reAsctime = regexp.MustCompile(`^([A-Za-z]{3}) +(\d{1,2}) (\d{1,2}):(\d{2}):(\d{2}) (\d{4})` + zoneRe)
)

// zoneMinutes are the zone names of GNU date's parser, as offsets from UTC in minutes.
var zoneMinutes = map[string]int64{
	"GMT": 0, "UT": 0, "UTC": 0, "Z": 0, "WET": 0, "WEST": 60, "BST": 60, "ART": -180, "BRT": -180, "BRST": -120,
	"NST": -210, "NDT": -150, "AST": -240, "ADT": -180, "CLT": -240, "CLST": -180, "EST": -300, "EDT": -240,
	"CST": -360, "CDT": -300, "MST": -420, "MDT": -360, "PST": -480, "PDT": -420, "AKST": -540, "AKDT": -480,
	"HST": -600, "HAST": -600, "HADT": -540, "SST": -660, "WAT": 60, "CET": 60, "CEST": 120, "MET": 60,
	"MEZ": 60, "MEST": 120, "MESZ": 120, "EET": 120, "EEST": 180, "CAT": 120, "SAST": 120, "EAT": 180,
	"MSK": 180, "MSD": 240, "IST": 330, "SGT": 480, "KST": 540, "JST": 540, "GST": 600, "NZST": 720, "NZDT": 780,
}

// zoneOffset is the offset in seconds of a zone name or "+hhmm"; none means GMT (TZ=GMT).
func zoneOffset(z string) (int64, bool) {
	if z == "" {
		return 0, true
	}
	if z[0] == '+' || z[0] == '-' {
		h, _ := strconv.Atoi(z[1:3])
		m, _ := strconv.Atoi(z[3:5])
		off := int64(h*3600 + m*60)
		if z[0] == '-' {
			off = -off
		}
		return off, true
	}
	m, ok := zoneMinutes[strings.ToUpper(z)]
	return m * 60, ok
}

func civil(year, month, day, hh, mm, ss string) (int64, bool) {
	mo, ok := monthsShort[strings.ToLower(month)]
	if !ok {
		return 0, false
	}
	y, _ := strconv.Atoi(year)
	d, _ := strconv.Atoi(day)
	h, _ := strconv.Atoi(hh)
	mi, _ := strconv.Atoi(mm)
	se, _ := strconv.Atoi(ss)
	if d < 1 || d > 31 || h > 24 || mi > 59 || se > 60 {
		return 0, false
	}
	// days from civil, proleptic Gregorian
	yy := int64(y)
	if mo <= 2 {
		yy--
	}
	era := yy / 400
	if yy < 0 && yy%400 != 0 {
		era--
	}
	yoe := yy - era*400
	m := int64(mo)
	if m > 2 {
		m -= 3
	} else {
		m += 9
	}
	doy := (153*m+2)/5 + int64(d) - 1
	doe := yoe*365 + yoe/4 - yoe/100 + doy
	days := era*146097 + doe - 719468
	return days*86400 + int64(h)*3600 + int64(mi)*60 + int64(se), true
}

// matchHeaderKey is match_httpheader_key: the number of lines that start with "key:" after spaces, and the
// value of the first; with more than one it adds the <hint>_multiple finding and takes the value from the
// first line that contains "key:" anywhere.
func (st *state) matchHeaderKey(key, hint string) (int, string) {
	re := regexp.MustCompile(`(?i)^ *` + key + `:`)
	found := grep(st.file, re)
	switch len(found) {
	case 0:
		return 0, ""
	case 1:
		_, v, _ := strings.Cut(found[0], ":")
		return 1, stripLeadingSpace(stripLF(v))
	}
	var v string
	lower := strings.ToLower(key + ":")
	for _, l := range lines(st.file) {
		if strings.Contains(strings.ToLower(l), lower) {
			_, v, _ = strings.Cut(l, ":")
			break
		}
	}
	v = stripLeadingSpace(stripLF(v))
	st.add(hint+"_multiple", "MEDIUM", "Multiple "+hint+" headers. Using first header: "+v)
	return len(found), v
}

var (
	reIncludeSub = regexp.MustCompile(`(?i)\bincludeSubDomains\b`)
	rePreload    = regexp.MustCompile(`(?i)\bpreload\b`)
	reIsNumber   = regexp.MustCompile(`^[1-9][0-9]*$`)
)

// runHSTS is run_hsts without --phone-out.
func (st *state) runHSTS() {
	n, v := st.matchHeaderKey("Strict-Transport-Security", "HSTS")
	if n == 0 {
		st.add("HSTS", "LOW", "not offered")
		return
	}
	age := v
	if _, after, ok := strings.Cut(age, "="); ok {
		age = after
	}
	age, _, _ = strings.Cut(age, ";")
	age = stripTrailingSpace(age)
	if strings.Contains(age, `"`) {
		age = strings.Trim(age, `"`)
	}
	// is_number wants a leading digit other than 0: max-age=0 is "not a number", and the branches for a
	// missing max-age and for 0 can't be reached
	if !reIsNumber.MatchString(age) {
		st.add("HSTS_time", "MEDIUM", "misconfiguration, specified not a number for max-age")
		st.hsts = model.HSTSMisconfigured
	} else {
		sec, _ := strconv.ParseInt(age, 10, 64) // bash arithmetic is 64 bit too
		days := sec / 86400
		ds, ss := strconv.FormatInt(days, 10), strconv.FormatInt(sec, 10)
		if sec >= hstsMin {
			st.add("HSTS_time", "OK", ds+" days (="+ss+" seconds) > "+strconv.Itoa(hstsMin)+" seconds")
		} else {
			st.add("HSTS_time", "MEDIUM", "max-age too short. "+ds+" days (="+ss+" seconds) < "+strconv.Itoa(hstsMin)+" seconds")
			st.hsts = model.HSTSTooShort
		}
	}
	if reIncludeSub.MatchString(v) {
		st.add("HSTS_subdomains", "OK", "includes subdomains")
	} else {
		st.add("HSTS_subdomains", "INFO", "only for this domain")
	}
	if rePreload.MatchString(v) {
		st.add("HSTS_preload", "OK", "domain IS marked for preloading")
	} else {
		st.add("HSTS_preload", "INFO", "domain is NOT marked for preloading")
	}
}

var reServerLine = regexp.MustCompile(`(?i)^Server[^-]`)

// grepWord is the -w of BusyBox grep for a pattern anchored at the line start: the match must end before
// a character that isn't a letter, digit or underscore (or at the end of the line).
func grepWord(l string, re *regexp.Regexp) bool {
	loc := re.FindStringIndex(l)
	if loc == nil {
		return false
	}
	return loc[1] == len(l) || !isWordByte(l[loc[1]])
}

// runServerBanner is run_server_banner.
func (st *state) runServerBanner() {
	var found []string
	for _, l := range lines(st.file) {
		if grepWord(l, reServerLine) {
			found = append(found, l)
		}
	}
	if len(found) == 0 {
		st.add("banner_server", "INFO", "No Server banner line in header, interesting!")
		return
	}
	var b strings.Builder
	for _, l := range found {
		if strings.HasPrefix(l, "Server: ") {
			l = l[len("Server: "):]
		} else if strings.HasPrefix(l, "server: ") {
			l = l[len("server: "):]
		}
		b.WriteString(l)
	}
	banner := stripLF(b.String())
	if banner == "" {
		st.add("banner_server", "INFO", "Server banner is empty")
		return
	}
	st.add("banner_server", "INFO", banner)
}

// the ^ after X-OWA-Version can't match in an ERE, so that header never counts
var reApplBanner = regexp.MustCompile(`(?i)^X-Powered-By|^X-AspNet-Version|^X-Version|^Liferay-Portal|^X-TYPO3-Parsetime|^MicrosoftSharePointTeamServices`)

// runApplBanner is run_appl_banner.
func (st *state) runApplBanner() {
	found := grep(st.file, reApplBanner)
	if len(found) == 0 {
		st.add("banner_application", "INFO", "No application banner found")
		return
	}
	var parts []string
	for _, l := range found {
		parts = append(parts, stripLF(l))
	}
	st.add("banner_application", "INFO", strings.Join(parts, ", "))
}

var reRPBanner = regexp.MustCompile(`(?i)^Via:|^X-Cache|^X-Squid|^X-Varnish:|^X-Server-Name:|^X-Server-Port:|^x-forwarded|^Forwarded`)

// runRPBanner is run_rp_banner: the lines joined without a separator.
func (st *state) runRPBanner() {
	found := grep(st.file, reRPBanner)
	if len(found) == 0 {
		st.out = append(st.out, report.Finding{ID: "banner_reverseproxy", Severity: "INFO", CWE: "CWE-200", Finding: "--"})
		return
	}
	var b strings.Builder
	for _, l := range found {
		b.WriteString(stripLF(readLine(l)))
	}
	f := finding("banner_reverseproxy", "INFO", b.String())
	f.CWE = "CWE-200"
	st.out = append(st.out, f)
}

var (
	reSetCookie   = regexp.MustCompile(`(?i)^Set-Cookie`)
	reCookieField = regexp.MustCompile(`[Ss][Ee][Tt]-[Cc][Oo][Oo][Kk][Ii][Ee]:`)
	// The attribute at its position, with a value (RFC 6265 ignores it); a CR only before the end of the
	// line, as sanitze_http_header keeps CRLF.
	reSecure   = regexp.MustCompile(`(?i);[ \t]*secure[ \t]*(=[^;\r]*)?([ \t]*;|[ \t]*\r?$)`)
	reHttpOnly = regexp.MustCompile(`(?i);[ \t]*httponly[ \t]*(=[^;\r]*)?([ \t]*;|[ \t]*\r?$)`)
)

// runCookieFlags is run_cookie_flags, with the F5 and NetScaler cookie checks.
func (st *state) runCookieFlags() {
	msg := ""
	if !strings.Contains(st.status, "20") {
		if regexp.MustCompile(`301|302`).MatchString(st.status) {
			msg = " (30x detected, better try target URL of 30x)"
		} else {
			msg = " (maybe missed the application)"
		}
	}
	at := ` at "` + st.path + `"`
	found := grep(st.file, reSetCookie)
	if len(found) == 0 {
		st.add("cookie_count", "INFO", "0"+at+msg)
		return
	}
	n := len(found)
	st.add("cookie_count", "INFO", strconv.Itoa(n)+at+msg)
	secure, httpOnly := 0, 0
	for _, l := range found {
		if reSecure.MatchString(l) {
			secure++
		}
		if reHttpOnly.MatchString(l) {
			httpOnly++
		}
	}
	ns, nn := strconv.Itoa(secure), strconv.Itoa(n)
	if n == secure {
		st.add("cookie_secure", "OK", "All ("+nn+")"+at+" marked as secure")
	} else {
		st.add("cookie_secure", "INFO", ns+"/"+nn+at+" marked as secure")
	}
	if n == httpOnly {
		st.add("cookie_httponly", "OK", "All ("+nn+")"+at+" marked as HttpOnly"+msg)
	} else {
		st.add("cookie_httponly", "INFO", strconv.Itoa(httpOnly)+"/"+nn+at+" marked as HttpOnly"+msg)
	}
	var all []string
	for _, l := range found {
		if reCookieField.MatchString(l) {
			all = append(all, field(l, 2))
		}
	}
	st.f5Cookies(all)
	st.netscalerCookies(all)
}

// field is awk's $n with the default separator.
func field(l string, n int) string {
	f := strings.FieldsFunc(l, func(r rune) bool { return r == ' ' || r == '\t' })
	if n-1 < len(f) {
		return f[n-1]
	}
	return ""
}

var securityHeaders = []struct{ name, sev string }{
	{"X-Frame-Options", "OK"}, {"X-Content-Type-Options", "OK"}, {"Content-Security-Policy", "OK"},
	{"X-Content-Security-Policy", "INFO"}, {"X-WebKit-CSP", "INFO"}, {"Content-Security-Policy-Report-Only", "OK"},
	{"Expect-CT", "INFO"}, {"Permissions-Policy", "OK"}, {"Cross-Origin-Opener-Policy", "INFO"},
	{"Cross-Origin-Resource-Policy", "INFO"}, {"Cross-Origin-Embedder-Policy", "INFO"}, {"X-XSS-Protection", "INFO"},
	{"Access-Control-Allow-Origin", "INFO"}, {"Access-Control-Allow-Credentials", "INFO"}, {"Upgrade", "INFO"},
	{"X-Served-By", "INFO"}, {"Referrer-Policy", "INFO"}, {"X-UA-Compatible", "INFO"}, {"Cache-Control", "INFO"},
	{"Pragma", "INFO"}, {"X-Permitted-Cross-Domain-Policies", "INFO"}, {"Origin-Agent-Cluster", "INFO"},
	{"Document-Policy", "INFO"}, {"Clear-Site-Data", "INFO"}, {"Reporting-Endpoints", "INFO"}, {"Report-To", "INFO"},
	{"NEL", "INFO"},
}

// runSecurityHeaders is run_security_headers.
func (st *state) runSecurityHeaders() {
	have := false
	for _, h := range securityHeaders {
		n, v := st.matchHeaderKey(h.name, h.name)
		if n >= 1 {
			have = true
			st.add(h.name, h.sev, v)
		}
	}
	if !have {
		st.add("security_headers", "MEDIUM", "--")
	}
}
