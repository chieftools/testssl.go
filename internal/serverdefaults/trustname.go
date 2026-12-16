// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package serverdefaults

import (
	"regexp"
	"strings"

	"github.com/chieftools/testssl.go/internal/model"
	"github.com/chieftools/testssl.go/internal/report"
)

// compareName is compare_server_name_to_cert: 1 SAN match, 2 SAN wildcard match, plus 4 CN match or 8 CN
// wildcard match, plus 128 when the certificate has a wildcard name at all. hasDNS: there are DNS SANs.
func compareName(servername string, id *identity) (ret int, hasDNS bool) {
	servername = strings.ToUpper(servername)
	for _, san := range id.dns {
		if san != "" {
			hasDNS = true
			if strings.ToUpper(san) == servername {
				ret = 1
				break
			}
		}
	}
	if ret == 0 {
		for _, ip := range id.ips {
			if ip != "" && ip == servername {
				ret = 1
				break
			}
		}
	}
	wildcard := 0
	if ret == 0 {
		for _, san := range id.dns {
			if san == "" || !isWildcard(san) {
				continue
			}
			wildcard = 128
			if wildcardMatch(servername, san) {
				ret = 2
				break
			}
		}
	}
	cnMatch := 0
	for _, cn := range id.cns {
		if !cnChars.MatchString(cn) {
			continue
		}
		if strings.ToUpper(cn) == servername {
			cnMatch = 4
			break
		}
		if !isWildcard(cn) {
			continue
		}
		wildcard = 128
		if wildcardMatch(servername, cn) {
			cnMatch = 8
		}
	}
	return ret + cnMatch + wildcard, hasDNS
}

var (
	cnChars       = regexp.MustCompile(`^[_.a-zA-Z0-9*\-]*$`)
	leadingLabel  = regexp.MustCompile(`^[_a-zA-Z0-9\-]*`)
	wildcardRest  = regexp.MustCompile(`^[_.a-zA-Z0-9\-]*`)
	leadingUpper  = regexp.MustCompile(`^[_A-Z0-9\-]*\*`)
	wildcardLabel = regexp.MustCompile(`^[_A-Z0-9\-]*`)
)

// isWildcard: a name with one "*" in its first label and nothing but name characters after it.
func isWildcard(name string) bool {
	if strings.HasPrefix(name, "xn--") {
		return false
	}
	base := leadingLabel.ReplaceAllString(name, "")
	if !strings.HasPrefix(base, "*") {
		return false
	}
	return wildcardRest.ReplaceAllString(base[1:], "") == ""
}

// wildcardMatch is testssl.sh's wildcard_match.
func wildcardMatch(servername, certname string) bool {
	if len(servername) < len(certname) || !isWildcard(certname) {
		return false
	}
	certname = strings.ToUpper(certname)
	servername = strings.ToUpper(servername)
	base := leadingUpper.ReplaceAllString(certname, "")
	part1 := len(certname) - len(base) - 1
	lenWildcard := len(servername) - len(certname) + 1
	offset := len(servername) - len(base)
	if servername[:part1] != certname[:part1] || servername[offset:] != base {
		return false
	}
	return wildcardLabel.ReplaceAllString(servername[part1:part1+lenWildcard], "") == ""
}

func trustText(code int, hasDNS bool) string {
	switch code % 128 {
	case 0:
		return "certificate does not match supplied URI"
	case 1:
		return "Ok via SAN"
	case 2:
		return "Ok via SAN wildcard"
	case 4:
		if hasDNS {
			return "via CN, but not SAN"
		}
		return "via CN only"
	case 5:
		return "Ok via SAN and CN"
	case 6:
		return "Ok via SAN wildcard and CN"
	case 8:
		if hasDNS {
			return "via CN wildcard, but not SAN"
		}
		return "via CN (wildcard) only"
	case 9:
		return "Ok via CN wildcard and SAN"
	case 10:
		return "Ok via SAN wildcard and CN wildcard"
	}
	return ""
}

// trust writes cert_trust and cert_trust_wildcard, and returns the result of the comparison with SNI.
func trust(s *model.Server, c *cert, sniUsed bool, cnNoSNI string, http bool, postfix string) ([]report.Finding, int) {
	sni, hasDNS := compareName(s.Hostname, c.identity())
	text := trustText(sni, hasDNS)
	sev := "OK"
	switch sni % 128 {
	case 0:
		sev = "HIGH"
	case 4, 8:
		sev = "MEDIUM"
		if http {
			sev = "HIGH"
		}
	}
	nosni, hasDNSNoSNI, haveNoSNI := 0, false, false
	if cnNoSNI != "" {
		id := s.NoSNICert
		nosni, hasDNSNoSNI = compareName(s.Hostname, &identity{cns: id.CNs, dns: id.DNSNames, ips: id.IPs})
		haveNoSNI = true
	}
	a, b := sni%128, nosni%128
	suffix := ""
	switch {
	case !sniUsed:
	case a == b && haveNoSNI && hasDNS == hasDNSNoSNI, a == 0 && b == 0:
		suffix = " (same w/o SNI)"
	case b == 0:
		if a == 4 || a == 8 {
			suffix = " (w/o SNI: certificate does not match supplied URI)"
		} else {
			suffix = " (SNI mandatory)"
		}
	case b == 4 || b == 8 || a == 4 || a == 8:
		if t := trustText(nosni, hasDNSNoSNI); t != "" {
			suffix = " (w/o SNI: " + t + ")"
		}
	case a != 0:
		suffix = " (works w/o SNI)"
	default:
		suffix = " (however, works w/o SNI)"
	}
	out := []report.Finding{finding("cert_trust"+postfix, sev, text+suffix)}
	if sni&128 != 0 || nosni&128 != 0 {
		out = append(out, finding("cert_trust_wildcard"+postfix, "LOW", "trust is via wildcard"))
	}
	return out, sni
}

// WildcardTrust reports whether matching the host name against the names flags the certificate as a wildcard
// certificate (cert_trust_wildcard). The oracle uses it to tell which certificate caused that finding.
func WildcardTrust(host string, id *model.Identity) bool {
	code, _ := compareName(host, &identity{cns: id.CNs, dns: id.DNSNames, ips: id.IPs})
	return code&128 != 0
}
