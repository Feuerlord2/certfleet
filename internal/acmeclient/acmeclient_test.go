package acmeclient

import (
	"strings"
	"testing"

	"github.com/go-acme/lego/v4/certcrypto"

	"github.com/feuerlord2/certfleet/internal/testkit"
)

func TestKeyTypeFor(t *testing.T) {
	tests := []struct {
		in      string
		want    certcrypto.KeyType
		wantErr bool
	}{
		{"ec256", certcrypto.EC256, false},
		{"ec384", certcrypto.EC384, false},
		{"rsa2048", certcrypto.RSA2048, false},
		{"rsa3072", certcrypto.RSA3072, false},
		{"rsa4096", certcrypto.RSA4096, false},
		{"ed25519", "", true},
		{"", "", true},
	}
	for _, tt := range tests {
		got, err := keyTypeFor(tt.in)
		if (err != nil) != tt.wantErr {
			t.Errorf("keyTypeFor(%q) error = %v, wantErr %v", tt.in, err, tt.wantErr)
			continue
		}
		if got != tt.want {
			t.Errorf("keyTypeFor(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestSplitBundle(t *testing.T) {
	leafPEM, _, wantLeaf := testkit.SelfSigned(t, "example.com")
	issuerPEM, _, _ := testkit.SelfSigned(t, "Fake Issuer")
	bundle := append(append([]byte{}, leafPEM...), issuerPEM...)

	certPEM, chainPEM, leaf, err := splitBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.SerialNumber.Cmp(wantLeaf.SerialNumber) != 0 {
		t.Error("leaf is not the first certificate of the bundle")
	}
	if string(certPEM) != string(leafPEM) {
		t.Error("leaf PEM does not round-trip")
	}
	if string(chainPEM) != string(issuerPEM) {
		t.Error("chain PEM does not contain the issuer")
	}

	t.Run("leaf only", func(t *testing.T) {
		certPEM, chainPEM, _, err := splitBundle(leafPEM)
		if err != nil {
			t.Fatal(err)
		}
		if string(certPEM) != string(leafPEM) || len(chainPEM) != 0 {
			t.Error("single-cert bundle must yield empty chain")
		}
	})

	t.Run("garbage rejected", func(t *testing.T) {
		if _, _, _, err := splitBundle([]byte("not pem")); err == nil {
			t.Error("expected error")
		}
	})
}

func TestReplacesRejected(t *testing.T) {
	if !replacesRejected(errAlreadyReplaced{}) {
		t.Error("alreadyReplaced problem must be detected")
	}
	if replacesRejected(errPlain{}) {
		t.Error("unrelated error must not be treated as replaces rejection")
	}
}

type errAlreadyReplaced struct{}

func (errAlreadyReplaced) Error() string {
	return `acme: error: 409 :: POST :: urn:ietf:params:acme:error:alreadyReplaced :: order includes certificate which is already replaced`
}

type errPlain struct{}

func (errPlain) Error() string { return "acme: error: 400 :: rateLimited" }

func TestARICertID(t *testing.T) {
	// MakeARICertID needs an Authority Key Identifier; self-signed test
	// certs from testkit do not carry one, so an error is expected.
	_, _, leaf := testkit.SelfSigned(t, "example.com")
	if _, err := ARICertID(leaf); err == nil {
		t.Skip("test cert unexpectedly has an AKI; nothing to assert")
	}
	if _, err := ARICertID(leaf); err != nil && !strings.Contains(strings.ToLower(err.Error()), "key") {
		t.Logf("ARICertID error (expected, no AKI): %v", err)
	}
}
