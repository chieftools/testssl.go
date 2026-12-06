package rating

import (
	"testing"

	"github.com/chieftools/testssl.go/internal/model"
	"github.com/chieftools/testssl.go/internal/report"
)

func modern() *model.Server {
	return &model.Server{
		Protocols: map[model.Protocol]model.Offer{
			model.SSLv2: model.NotOffered, model.SSLv3: model.NotOffered, model.TLS10: model.NotOffered,
			model.TLS11: model.NotOffered, model.TLS12: model.Offered, model.TLS13: model.Offered,
		},
		Ciphers: []model.OfferedCipher{
			{Protocol: model.TLS12, Code: "c02b"}, {Protocol: model.TLS12, Code: "c02c"},
			{Protocol: model.TLS13, Code: "1301"}, {Protocol: model.TLS13, Code: "1302"},
		},
		Certs: []model.Cert{{KeyAlgo: "EC", KeyBits: 256}},
	}
}

func get(t *testing.T, fs []report.Finding, id string) string {
	t.Helper()
	for _, f := range fs {
		if f.ID == id {
			return f.Finding
		}
	}
	t.Fatalf("no %s in %+v", id, fs)
	return ""
}

func TestModernServer(t *testing.T) {
	fs := Rate(modern())
	for id, want := range map[string]string{
		"protocol_support_score": "100", "key_exchange_score": "100", "cipher_strength_score": "90",
		"final_score": "96", "overall_grade": "A+",
	} {
		if got := get(t, fs, id); got != want {
			t.Errorf("%s = %s, want %s", id, got, want)
		}
	}
}

func TestLegacyProtocolsCapToB(t *testing.T) {
	s := modern()
	s.Protocols[model.TLS10] = model.Offered
	s.Protocols[model.TLS11] = model.Offered
	s.Certs[0] = model.Cert{KeyAlgo: "RSA", KeyBits: 2048}
	fs := Rate(s)
	if got := get(t, fs, "overall_grade"); got != "B" {
		t.Errorf("grade %s, want B", got)
	}
	// sort -ru puts "TLS 1.1" before "TLS 1.0"
	if get(t, fs, "grade_cap_reason_1") != "Grade capped to B. TLS 1.1 offered" ||
		get(t, fs, "grade_cap_reason_2") != "Grade capped to B. TLS 1.0 offered" {
		t.Errorf("reasons in wrong order: %+v", fs)
	}
	if got := get(t, fs, "protocol_support_score"); got != "95" {
		t.Errorf("protocol score %s, want 95", got)
	}
}

func TestWarningGivesAMinus(t *testing.T) {
	s := modern()
	s.HSTS = model.HSTSTooShort
	if got := get(t, Rate(s), "overall_grade"); got != "A-" {
		t.Errorf("grade %s, want A-", got)
	}
}

func TestHardCaps(t *testing.T) {
	s := modern()
	s.Certs[0].Expired = true
	s.Certs[0].NameMismatch = true // M is set before T in testssl.sh, so T wins
	fs := Rate(s)
	if got := get(t, fs, "overall_grade"); got != "T" {
		t.Errorf("grade %s, want T", got)
	}
	if got := get(t, fs, "final_score"); got != "0" {
		t.Errorf("final score %s, want 0", got)
	}
}

func TestDHGroupDoesNotChangeKeyScore(t *testing.T) {
	s := modern()
	s.Ciphers = append(s.Ciphers, model.OfferedCipher{Protocol: model.TLS12, Code: "9f", KxAlgo: "DH", KxBits: 1024})
	if got := get(t, Rate(s), "key_exchange_score"); got != "100" {
		t.Errorf("key exchange score %s, want 100 (testssl.sh ignores the DH group)", got)
	}
}

func TestExportCap(t *testing.T) {
	s := modern()
	s.Protocols[model.TLS10] = model.Offered
	s.Ciphers = append(s.Ciphers, model.OfferedCipher{Protocol: model.TLS10, Code: "03"}) // EXP-RC4-MD5
	if got := get(t, Rate(s), "overall_grade"); got != "F" {
		t.Errorf("grade with an export cipher = %s, want F", got)
	}
}
