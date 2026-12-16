// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

// Command genlists extracts the cipher lists that testssl.sh hard-codes in its checks (vulnerabilities,
// cipher categories) from upstream/testssl.sh and writes them as Go. Run it (go generate ./...) after updating
// upstream/: a change of a list then shows up in the diff of internal/*/lists_gen.go.
package main

import (
	"bytes"
	"fmt"
	"go/format"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/chieftools/testssl.go/internal/ciphers"
)

// header is the license header of every Go file.
const header = "// SPDX-License-Identifier: GPL-2.0-only\n" +
	"// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),\n" +
	"// changed by the testssl.go authors since December 2026. See README.md, \"Credits and license\".\n\n"

// root is the repository root, relative to the package directory go generate runs in.
const root = "../../"

type list struct {
	pkg, fn, local, goName string
	// width is the length of a cipher code in bytes: 2, or 3 for SSLv2 lists.
	width int
	// strings: a space separated list of words instead of cipher hex codes.
	strings bool
	// array: a bash array of quoted words, local -a name=("a" "b"), instead of a string.
	array bool
	// pattern overrides how the list is found in the function; its first group is the list.
	pattern string
}

var lists = []list{
	{pkg: "vulns", fn: "run_lucky13", local: "cbc_ciphers_hex1", goName: "lucky13CBC1", width: 2},
	{pkg: "vulns", fn: "run_lucky13", local: "cbc_ciphers_hex2", goName: "lucky13CBC2", width: 2},
	{pkg: "vulns", fn: "run_sweet32", local: "sweet32_ciphers_hex", goName: "sweet32Ciphers", width: 2},
	{pkg: "vulns", fn: "run_sweet32", local: "ssl2_sweet32_ciphers_hex", goName: "sweet32SSLv2Ciphers", width: 3},
	{pkg: "vulns", fn: "run_ssl_poodle", local: "cbc_ciphers_hex", goName: "poodleCBC", width: 2},
	{pkg: "vulns", fn: "run_freak", local: "exportrsa_tls_cipher_list_hex", goName: "freakExportRSA", width: 2},
	{pkg: "vulns", fn: "run_freak", local: "exportrsa_ssl2_cipher_list_hex", goName: "freakExportRSASSLv2", width: 3},
	{pkg: "vulns", fn: "run_logjam", local: "exportdh_cipher_list_hex", goName: "logjamExportDH", width: 2},
	{pkg: "vulns", fn: "run_logjam", local: "all_dh_ciphers", goName: "logjamAllDH", width: 2},
	{pkg: "vulns", fn: "run_beast", local: "cbc_ciphers_hex", goName: "beastCBC", width: 2},
	{pkg: "vulns", fn: "run_winshock", local: "wsfixed_ciphers", goName: "winshockFixed", width: 2},
	{pkg: "vulns", fn: "run_winshock", local: "aria_ciphers", goName: "winshockARIA", width: 2},
	{pkg: "vulns", fn: "run_winshock", local: "camellia_ciphers", goName: "winshockCamellia", width: 2},
	{pkg: "vulns", fn: "run_winshock", local: "chacha_ccm_ciphers", goName: "winshockChaChaCCM", width: 2},
	{pkg: "vulns", fn: "run_winshock", local: "more_excluded_ciphers", goName: "winshockMoreExcluded", width: 2},
	{pkg: "vulns", fn: "run_winshock", local: "allowed_curves", goName: "winshockAllowedCurves", width: 2, strings: true},
	{pkg: "vulns", fn: "run_robot", local: "cipherlist", goName: "robotRSA", width: 2},
	{pkg: "vulns", fn: "run_robot", local: "aes_gcm_cbc_cipherlist", goName: "robotAESRSA", width: 2},
	{pkg: "fs", fn: "run_fs", local: "curves_ossl", goName: "curvesOSSL", array: true},
	{pkg: "fs", fn: "run_fs", local: "curves_bits", goName: "curvesBits", array: true},
	{pkg: "fs", fn: "run_fs", local: "ffdhe_groups_output", goName: "ffdheGroups", array: true},
	{pkg: "probe", fn: "get_server_certificate", local: "a_rsa", goName: "certARSA", width: 2},
	{pkg: "probe", fn: "get_server_certificate", local: "e_rsa", goName: "certERSA", width: 2},
	{pkg: "probe", fn: "get_server_certificate", local: "a_dss", goName: "certADSS", width: 2},
	{pkg: "probe", fn: "get_server_certificate", local: "a_dh", goName: "certADH", width: 2},
	{pkg: "probe", fn: "get_server_certificate", local: "a_ecdh", goName: "certAECDH", width: 2},
	{pkg: "probe", fn: "get_server_certificate", local: "a_ecdsa", goName: "certAECDSA", width: 2},
	{pkg: "probe", fn: "get_server_certificate", local: "a_gost", goName: "certAGOST", width: 2},
	{pkg: "probe", fn: "determine_tls_extensions", local: "cbc_cipher_list_hex", goName: "tlsExtCBC", width: 2},
	{pkg: "probe", fn: "run_fs", local: "curves_hex", goName: "curvesHex", array: true},
	{pkg: "probe", fn: "run_fs", local: "curves_ossl", goName: "curvesOSSL", array: true},
	{pkg: "probe", fn: "run_fs", local: "curves_ossl_output", goName: "curvesOutput", array: true},
	{pkg: "probe", fn: "run_fs", local: "curves_deprecated", goName: "curvesDeprecated", array: true},
	{pkg: "probe", fn: "run_fs", local: "ffdhe_groups_hex", goName: "ffdheGroupsHex", array: true},
	{pkg: "probe", fn: "run_fs", local: "ffdhe_groups_output", goName: "ffdheGroupsOutput", array: true},
	{pkg: "probe", fn: "run_fs", local: "sigalgs_hex", goName: "sigAlgsHex", array: true},
	{pkg: "probe", fn: "run_fs", local: "sigalgs_strings", goName: "sigAlgsStrings", array: true},
	{pkg: "cipherlists", fn: "run_cipherlists", local: "null_ciphers", goName: "nullCiphers", width: 2},
	{pkg: "cipherlists", fn: "run_cipherlists", local: "sslv2_null_ciphers", goName: "nullSSLv2", width: 3},
	{pkg: "cipherlists", fn: "run_cipherlists", local: "anon_ciphers", goName: "anonCiphers", width: 2},
	{pkg: "cipherlists", fn: "run_cipherlists", local: "sslv2_anon_ciphers", goName: "anonSSLv2", width: 3},
	{pkg: "cipherlists", fn: "run_cipherlists", local: "exp_ciphers", goName: "expCiphers", width: 2},
	{pkg: "cipherlists", fn: "run_cipherlists", local: "sslv2_exp_ciphers", goName: "expSSLv2", width: 3},
	{pkg: "cipherlists", fn: "run_cipherlists", local: "low_ciphers", goName: "lowCiphers", width: 2},
	{pkg: "cipherlists", fn: "run_cipherlists", local: "sslv2_low_ciphers", goName: "lowSSLv2", width: 3},
	{pkg: "cipherlists", fn: "run_cipherlists", local: "tdes_ciphers", goName: "tdesCiphers", width: 2},
	{pkg: "cipherlists", fn: "run_cipherlists", local: "sslv2_tdes_ciphers", goName: "tdesSSLv2", width: 3},
	{pkg: "cipherlists", fn: "run_cipherlists", local: "obsoleted_ciphers", goName: "obsoletedCiphers", width: 2},
	{pkg: "cipherlists", fn: "run_cipherlists", local: "good_ciphers", goName: "goodCiphers", width: 2},
	{pkg: "cipherlists", fn: "run_cipherlists", local: "strong_ciphers", goName: "strongCiphers", width: 2},
	// appended to obsoleted_ciphers unless the server has the 128 cipher limit bug
	{pkg: "cipherlists", fn: "run_cipherlists", local: "obsoleted_ciphers", goName: "obsoletedNoSizeLimitBug", width: 2,
		pattern: `\|\| obsoleted_ciphers="\$\{obsoleted_ciphers\}, ([^"]*)"`},
}

func main() {
	src, err := os.ReadFile(root + "upstream/testssl.sh")
	if err != nil {
		fail(err)
	}
	commit, _ := os.ReadFile(root + "upstream/COMMIT")
	for _, pkg := range []string{"vulns", "cipherlists", "fs", "probe"} {
		var out bytes.Buffer
		fmt.Fprintf(&out, header+"// Code generated by cmd/genlists from upstream/testssl.sh (%s). DO NOT EDIT.\n\npackage %s\n\n",
			strings.Fields(string(commit))[0], pkg)
		for _, l := range lists {
			if l.pkg != pkg {
				continue
			}
			pattern := l.pattern
			switch {
			case pattern != "":
			case l.array:
				pattern = `(?m)^\s*local (?:-ai? )?` + l.local + `=\(([^)]*)\)`
			default:
				pattern = `(?m)^\s*(?:local (?:-r )?)?` + l.local + `=["']([^"']*)["']`
			}
			m := regexp.MustCompile(pattern).FindSubmatch(function(src, l.fn))
			if m == nil {
				fail(fmt.Errorf("%s: %s (%s) not found", l.fn, l.local, l.goName))
			}
			fmt.Fprintf(&out, "// %s is %s in %s().\nvar %s = []string{", l.goName, l.local, l.fn, l.goName)
			items := strings.Fields(string(m[1]))
			if l.array {
				for i := range items {
					items[i] = strings.Trim(items[i], `"`)
				}
			} else if !l.strings {
				items = codes(string(m[1]), l.width)
			}
			for i, it := range items {
				if i > 0 {
					out.WriteString(", ")
				}
				out.WriteString(strconv.Quote(it))
			}
			out.WriteString("}\n\n")
		}
		formatted, err := format.Source(out.Bytes())
		if err != nil {
			fail(err)
		}
		if err := os.WriteFile(root+"internal/"+pkg+"/lists_gen.go", formatted, 0o644); err != nil {
			fail(err)
		}
	}
}

// function returns the source of a bash function.
func function(src []byte, name string) []byte {
	start := bytes.Index(src, []byte("\n"+name+"()"))
	if start < 0 {
		fail(fmt.Errorf("function %s not found", name))
	}
	end := bytes.Index(src[start+1:], []byte("\n}\n"))
	return src[start : start+1+end]
}

// codes turns a testssl.sh hex list ("c0,28, 00,ff", "C0,3D,C0,3F", "00, 23", SSLv2's "03,00,80, 04,00,80")
// into cipher codes of width bytes each.
func codes(s string, width int) []string {
	var b []byte
	for _, x := range strings.Split(strings.Join(strings.Fields(s), ""), ",") {
		v, err := strconv.ParseUint(x, 16, 8)
		if err != nil {
			fail(fmt.Errorf("bad hex %q in %q", x, s))
		}
		b = append(b, byte(v))
	}
	if len(b)%width != 0 {
		fail(fmt.Errorf("%d bytes is not a multiple of %d in %q", len(b), width, s))
	}
	var out []string
	for i := 0; i < len(b); i += width {
		out = append(out, ciphers.CodeOf(b[i:i+width]))
	}
	return out
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "genlists:", err)
	os.Exit(1)
}
