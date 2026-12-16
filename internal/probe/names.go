// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package probe

import "fmt"

// extensionNames are the names testssl.sh gives the extensions of a ServerHello (parse_tls_serverhello),
// with extract_new_tls_extensions' renames applied.
var extensionNames = map[uint16]string{
	0: "server name", 1: "max fragment length", 2: "client certificate URL", 3: "trusted CA keys",
	4: "truncated HMAC", 5: "status request", 6: "user mapping", 7: "client authz", 8: "server authz",
	9: "cert type", 10: "supported_groups", 11: "EC point formats", 12: "SRP", 13: "signature algorithms",
	14: "use SRTP", 15: "heartbeat", 16: "application layer protocol negotiation",
	17: "certificate status version 2", 18: "signed certificate timestamps", 19: "client certificate type",
	20: "server certificate type", 21: "TLS padding", 22: "encrypt-then-mac", 23: "extended main secret",
	24: "token binding", 25: "cached info", 35: "session ticket", 41: "pre-shared key", 42: "early data",
	43: "supported versions", 44: "cookie", 45: "psk key exchange modes", 46: "ticket early data info",
	47: "certificate authorities", 48: "oid filters", 49: "post handshake auth",
	50: "signature algorithms cert", 52: "transparency info ", 58: "ticket request ", 13172: "next protocol",
	65281: "renegotiation info",
}

// ExtensionName is the name testssl.sh lists a server extension under ("session ticket/#35").
func ExtensionName(typ uint16) string {
	name, ok := extensionNames[typ]
	if !ok {
		name = "unrecognized extension"
	}
	return fmt.Sprintf("%s/#%d", name, typ)
}

// groupKx is how testssl.sh shows the key exchange of a group: the Kx of the cipher finding and its bits
// (0 when it shows none).
func groupKx(g uint16) (algo string, bits int) {
	switch {
	case g == 29:
		return "ECDH", 253
	case g == 30:
		return "ECDH", 448
	case g >= 0x100 && g <= 0x104:
		return "DH", []int{2048, 3072, 4096, 6144, 8192}[g-0x100]
	case g >= 0x11e9 && g <= 0x11ef:
		return "ECDH/MLKEM", 0
	case g == 0x6399:
		return "ECDH/Kyber", 0
	case g >= 0x200 && g <= 0x202:
		return []string{"MLKEM512", "MLKEM768", "MLKEM1024"}[g-0x200], 0
	}
	if bits, ok := curveBits[g]; ok {
		return "ECDH", bits
	}
	return "", 0
}

// curveBits is parse_tls_serverhello's dh_bits per named curve.
var curveBits = map[uint16]int{
	1: 163, 2: 162, 3: 163, 4: 193, 5: 193, 6: 232, 7: 233, 8: 238, 9: 281, 10: 282, 11: 407, 12: 409,
	13: 570, 14: 570, 15: 161, 16: 161, 17: 161, 18: 192, 19: 192, 20: 225, 21: 224, 22: 256, 23: 256,
	24: 384, 25: 521, 26: 256, 27: 384, 28: 512, 29: 253, 30: 448,
	// TLS 1.3 brainpool and SM2
	31: 256, 32: 384, 33: 512, 41: 256,
}
