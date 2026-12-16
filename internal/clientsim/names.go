// SPDX-License-Identifier: GPL-2.0-only
// Part of testssl.go, a Go translation of testssl.sh by Dirk Wetter and contributors (upstream/CREDITS.md),
// changed by the testssl.go authors since December 2026. See README.md, "Credits and license".

package clientsim

import "github.com/chieftools/testssl.go/internal/model"

var versions = map[uint16]model.Protocol{
	0x0300: model.SSLv3, 0x0301: model.TLS10, 0x0302: model.TLS11, 0x0303: model.TLS12, 0x0304: model.TLS13,
}

// group names: the client list uses IANA-ish names, testssl.sh's FS_ECDHE_curves OpenSSL names.
var groupAlias = map[string]string{"secp256r1": "prime256v1", "P-256": "prime256v1", "P-384": "secp384r1", "P-521": "secp521r1"}

func canonGroup(g string) string {
	if a, ok := groupAlias[g]; ok {
		return a
	}
	return g
}
