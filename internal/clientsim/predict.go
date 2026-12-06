package clientsim

import (
	"fmt"
	"strings"

	"github.com/chieftools/testssl.go/internal/ciphers"
	"github.com/chieftools/testssl.go/internal/model"
)

var versions = map[uint16]model.Protocol{
	0x0300: model.SSLv3, 0x0301: model.TLS10, 0x0302: model.TLS11, 0x0303: model.TLS12, 0x0304: model.TLS13,
}

var protoNames = map[model.Protocol]string{
	model.SSLv3: "SSLv3  ", model.TLS10: "TLSv1.0", model.TLS11: "TLSv1.1", model.TLS12: "TLSv1.2", model.TLS13: "TLSv1.3",
}

// group names: the client list uses IANA-ish names, testssl.sh's FS_ECDHE_curves OpenSSL names.
var groupAlias = map[string]string{"secp256r1": "prime256v1", "P-256": "prime256v1", "P-384": "secp384r1", "P-521": "secp521r1"}

var groupDisplay = map[string]string{
	"X25519": "253 bit ECDH (X25519)", "X448": "448 bit ECDH (X448)", "prime256v1": "256 bit ECDH (P-256)",
	"secp384r1": "384 bit ECDH (P-384)", "secp521r1": "521 bit ECDH (P-521)",
}

func canonGroup(g string) string {
	if a, ok := groupAlias[g]; ok {
		return a
	}
	return g
}

// Prediction is what a client is expected to negotiate.
type Prediction struct {
	Connects bool
	Protocol model.Protocol
	Cipher   *ciphers.Cipher
	Group    string // OpenSSL name of the key exchange group, "" for DH or RSA key transport
}

// Finding formats the prediction like testssl.sh's clientsimulation-* findings (whitespace aside).
func (p Prediction) Finding(s *model.Server) string {
	if !p.Connects {
		return "No connection"
	}
	name := p.Cipher.OpenSSL
	if p.Protocol == model.TLS13 {
		name = p.Cipher.RFC
	}
	kx := "no FS"
	switch {
	case p.Group != "":
		kx = groupDisplay[p.Group]
		if kx == "" {
			kx = p.Group
		}
	case strings.HasPrefix(p.Cipher.Kx, "DH"):
		kx = fmt.Sprintf("%d bit DH", s.DHBits)
	}
	return protoNames[p.Protocol] + " " + name + " " + kx
}

// GroupChoice is how the server is assumed to pick the key exchange group, which the model doesn't know.
type GroupChoice int

const (
	// FirstKeyShare: the first group the client sent a key share for that the server supports, else the first
	// supported group (a HelloRetryRequest). Typical for TLS 1.3 servers.
	FirstKeyShare GroupChoice = iota
	// FirstSupported: the first of the client's supported groups the server supports.
	FirstSupported
)

// Predict computes what the server negotiates with the client.
func Predict(c Client, s *model.Server, gc GroupChoice) Prediction {
	h, err := ParseHello(c.HandshakeHex)
	if err != nil {
		return Prediction{}
	}
	var proto model.Protocol
	found := false
	for v := h.Highest(); v >= c.Lowest && v >= 0x0300; v-- {
		p, ok := versions[v]
		if ok && s.Offers(p) {
			proto, found = p, true
			break
		}
	}
	if !found {
		return Prediction{}
	}

	var clientList []*ciphers.Cipher
	for _, code := range h.Ciphers {
		cc, ok := ciphers.ByCode(code)
		if !ok {
			continue
		}
		is13 := cc.Protocol == "TLSv1.3"
		if (proto == model.TLS13) != is13 || (proto < model.TLS12 && cc.Protocol == "TLSv1.2") {
			continue
		}
		clientList = append(clientList, cc)
	}
	serverList := s.CiphersFor(proto)
	supported := map[string]bool{}
	for _, oc := range serverList {
		supported[oc.Code] = true
	}
	offered := map[string]bool{}
	for _, cc := range clientList {
		offered[cc.Code] = true
	}

	var pick *ciphers.Cipher
	order := s.Order[proto]
	if order == model.OrderServerChaCha && len(clientList) > 0 && strings.Contains(clientList[0].Enc, "ChaCha") && supported[clientList[0].Code] {
		pick = clientList[0]
	}
	if pick == nil && (order == model.OrderServer || order == model.OrderServerChaCha) {
		for _, oc := range serverList {
			if offered[oc.Code] {
				pick, _ = ciphers.ByCode(oc.Code)
				break
			}
		}
	}
	if pick == nil {
		for _, cc := range clientList {
			if supported[cc.Code] {
				pick = cc
				break
			}
		}
	}
	if pick == nil {
		return Prediction{}
	}

	pr := Prediction{Connects: true, Protocol: proto, Cipher: pick}
	if proto == model.TLS13 || strings.HasPrefix(pick.Kx, "ECDH") {
		have := map[string]bool{}
		for _, g := range s.Groups {
			have[canonGroup(g)] = true
		}
		choose := func(list []uint16) string {
			for _, id := range list {
				if n := GroupNames[id]; have[n] {
					return n
				}
			}
			return ""
		}
		if gc == FirstKeyShare && proto == model.TLS13 {
			pr.Group = choose(h.KeyShares)
		}
		if pr.Group == "" {
			pr.Group = choose(h.Groups)
		}
	}
	if strings.HasPrefix(pick.Kx, "DH") && pr.Group == "" && s.DHBits > 0 {
		if (c.MinDHBits != -1 && s.DHBits < c.MinDHBits) || (c.MaxDHBits != -1 && s.DHBits > c.MaxDHBits) {
			return Prediction{}
		}
	}
	return pr
}
