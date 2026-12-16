// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package headers

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var (
	reF5Old       = regexp.MustCompile(`[0-9]{8,10}\.[0-9]{3,5}\.0000`)
	reF5RD4       = regexp.MustCompile(`^rd[0-9]{1,3}o0{20}f{4}[a-f0-9]{8}o[0-9]{1,5}`)
	reF5V6        = regexp.MustCompile(`^vi[a-f0-9]{32}\.[0-9]{1,5}`)
	reF5RD6       = regexp.MustCompile(`^rd[0-9]{1,3}o[a-f0-9]{32}o[0-9]{1,5}`)
	reF5Encrypted = regexp.MustCompile(`^!.*=$`)
	reNSCValue    = regexp.MustCompile(`^[0-9a-fA-F]{8}([0-9a-fA-F]{8}).*([0-9a-fA-F]{4})$`)
)

func (st *state) addCWE(id, sev, text, cwe string) {
	f := finding(id, sev, text)
	f.CWE = cwe
	st.out = append(st.out, f)
}

// dropCntrl is ${v//[[:cntrl:]]}.
func dropCntrl(v string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, v)
}

// f5Cookies is sub_f5_bigip_check. Its loop reads `IFS='=' read name value` and stops at the first cookie
// without a value.
func (st *state) f5Cookies(cookies []string) {
	for _, c := range cookies {
		name, value := readIFSEquals(c)
		if value == "" {
			return
		}
		value, _, _ = strings.Cut(value, ";")
		value = dropCntrl(value)
		switch {
		case reF5Old.MatchString(value):
			ip, port := f5IPOldStyle(value), f5PortDecode(value)
			st.addCWE("cookie_bigip_f5", "LOW", "Information leakage: F5 cookie "+name+" "+value+" is default IPv4 pool member "+ip+":"+port, "CWE-212")
		case reF5RD4.MatchString(value):
			rd := f5RoutedDomain(value)
			offset := 2 + len(rd) + 1 + 24
			port := value[strings.LastIndex(value, "o")+1:]
			ip := f5HexToIP(substr(value, offset, 8))
			st.addCWE("cookie_bigip_f5", "LOW", "Information leakage: F5 cookie "+name+" "+value+" is IPv4 pool member in routed domain "+rd+" "+ip+":"+port, "CWE-212")
		case reF5V6.MatchString(value):
			ip := f5HexToIP6(substr(value, 2, 32))
			port := value
			if i := strings.LastIndex(value, "."); i >= 0 {
				port = value[i+1:]
			}
			st.addCWE("cookie_bigip_f5", "LOW", "Information leakage: F5 cookie "+name+" "+value+" is default IPv6 pool member "+ip+":"+f5PortDecode(port), "CWE-212")
		case reF5RD6.MatchString(value):
			rd := f5RoutedDomain(value)
			offset := 2 + len(rd) + 1
			port := value[strings.LastIndex(value, "o")+1:]
			ip := f5HexToIP6(substr(value, offset, 32))
			st.addCWE("cookie_bigip_f5", "LOW", "Information leakage: F5 cookie "+name+" "+value+" is IPv6 pool member in routed domain "+rd+" "+ip+":"+port, "CWE-212")
		case reF5Encrypted.MatchString(value):
			if len(value) == 81 {
				st.addCWE("cookie_bigip_f5", "INFO", "encrypted F5 cookie named "+name, "CWE-212")
			}
		}
	}
}

// readIFSEquals is `IFS='=' read name value` (without -r): the name up to the first '=', the value the rest,
// minus a single trailing '=' when the rest is one field followed by it.
func readIFSEquals(l string) (string, string) {
	var b strings.Builder
	for i := 0; i < len(l); i++ {
		if l[i] == '\\' {
			if i+1 < len(l) {
				i++
				b.WriteByte(l[i])
			}
			continue
		}
		b.WriteByte(l[i])
	}
	l = b.String()
	name, rest, ok := strings.Cut(l, "=")
	if !ok {
		return name, ""
	}
	if strings.HasSuffix(rest, "=") && !strings.Contains(rest[:len(rest)-1], "=") {
		rest = rest[:len(rest)-1]
	}
	return name, rest
}

// substr is ${v:offset:n}.
func substr(v string, offset, n int) string {
	if offset >= len(v) {
		return ""
	}
	if offset+n > len(v) {
		n = len(v) - offset
	}
	return v[offset : offset+n]
}

// hex2 is $((16#xx)), 0 for an empty string.
func hex2(s string) int64 {
	n, _ := strconv.ParseInt(s, 16, 64)
	return n
}

// f5HexToIP is f5_hex2ip.
func f5HexToIP(h string) string {
	return fmt.Sprintf("%d.%d.%d.%d", hex2(substr(h, 0, 2)), hex2(substr(h, 2, 2)), hex2(substr(h, 4, 2)), hex2(substr(h, 6, 2)))
}

// f5HexToIP6 is f5_hex2ip6, with its dot in the middle.
func f5HexToIP6(h string) string {
	return "[" + substr(h, 0, 4) + ":" + substr(h, 4, 4) + ":" + substr(h, 8, 4) + ":" + substr(h, 12, 4) + "." +
		substr(h, 16, 4) + ":" + substr(h, 20, 4) + ":" + substr(h, 24, 4) + ":" + substr(h, 28, 4) + "]"
}

// f5RoutedDomain is f5_determine_routeddomain.
func f5RoutedDomain(v string) string {
	tmp, _, _ := strings.Cut(v, "o")
	return strings.Replace(tmp, "rd", "", 1)
}

// f5IPOldStyle is f5_ip_oldstyle: the number before the first dot as a little endian IPv4 address.
func f5IPOldStyle(v string) string {
	tmp, _, _ := strings.Cut(v, ".")
	n, _ := strconv.ParseUint(tmp, 10, 64)
	parts := strings.Split(f5HexToIP(fmt.Sprintf("%08x", n)), ".")
	return parts[3] + "." + parts[2] + "." + parts[1] + "." + parts[0]
}

// f5PortDecode is f5_port_decode: the number after the first dot, its two bytes swapped.
func f5PortDecode(v string) string {
	tmp := stripLF(v)
	tmp = strings.Replace(tmp, ".0000", "", 1)
	if _, after, ok := strings.Cut(tmp, "."); ok {
		tmp = after
	}
	n, _ := strconv.ParseUint(tmp, 10, 64)
	h := fmt.Sprintf("%04x", n)
	return strconv.FormatInt(hex2(substr(h, 2, 2)+substr(h, 0, 2)), 10)
}

// netscalerCookies is sub_nsc_cookie_check. Its name test `=~ ^[NSC_]` is a bracket expression: every
// cookie whose name starts with N, S, C or _ counts as a NetScaler cookie.
func (st *state) netscalerCookies(cookies []string) {
	for _, line := range cookies {
		if line == "" {
			continue
		}
		name, _, _ := strings.Cut(line, "=")
		value := line
		if _, after, ok := strings.Cut(line, "="); ok {
			value = after
		}
		value, _, _ = strings.Cut(value, ";")
		value = strings.TrimLeft(dropCntrl(value), "=")
		if name == "" || !strings.ContainsRune("NSC_", rune(name[0])) {
			continue
		}
		if m := reNSCValue.FindStringSubmatch(value); m != nil {
			ipHex, portHex := m[1], m[2]
			ipn := hex2(ipHex) ^ 0x03081e11
			h := fmt.Sprintf("%08x", ipn)
			ip := fmt.Sprintf("%d.%d.%d.%d", hex2(h[0:2]), hex2(h[2:4]), hex2(h[4:6]), hex2(h[6:8]))
			port := strconv.FormatInt(hex2(portHex)^0x3630, 10)
			vserver := nscServiceName(substr(name, 4, len(name)))
			st.addCWE("cookie_netscaler", "LOW", "Information leakage: NetScaler cookie "+name+" ("+value+`), vServer "`+vserver+`" at `+ip+":"+port, "CWE-200")
		} else {
			st.addCWE("cookie_netscaler", "INFO", "regular NetScaler cookie "+name+" issued, its value ("+value+") couldn't be decoded", "CWE-200")
		}
	}
}

// nscServiceName is nsc_decode_servicename: each letter one back in the alphabet.
func nscServiceName(n string) string {
	var b strings.Builder
	for i := 0; i < len(n); i++ {
		c := n[i]
		switch {
		case c >= 'a' && c <= 'z':
			b.WriteByte('a' + (c-'a'+25)%26)
		case c >= 'A' && c <= 'Z':
			b.WriteByte('A' + (c-'A'+25)%26)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}
