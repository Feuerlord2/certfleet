package connector

import (
	"context"
	"strings"
	"testing"

	"github.com/feuerlord2/certfleet/internal/testkit"
)

type fakeConnector struct{ name string }

func (f *fakeConnector) Name() string                           { return f.name }
func (f *fakeConnector) Deploy(context.Context, Material) error { return nil }
func (f *fakeConnector) Verify(context.Context, Material) error { return nil }

func TestRegistry(t *testing.T) {
	Register("fake", func(cfg []byte) (Connector, error) {
		return &fakeConnector{name: "fake"}, nil
	})

	t.Run("lookup registered", func(t *testing.T) {
		c, err := New("fake", nil)
		if err != nil {
			t.Fatal(err)
		}
		if c.Name() != "fake" {
			t.Errorf("Name() = %q", c.Name())
		}
	})

	t.Run("unknown connector lists available", func(t *testing.T) {
		_, err := New("nosuch", nil)
		if err == nil {
			t.Fatal("expected error")
		}
		if !strings.Contains(err.Error(), `unknown connector "nosuch"`) || !strings.Contains(err.Error(), "fake") {
			t.Errorf("error = %v", err)
		}
	})

	t.Run("duplicate registration panics", func(t *testing.T) {
		defer func() {
			if recover() == nil {
				t.Error("expected panic on duplicate Register")
			}
		}()
		Register("fake", func([]byte) (Connector, error) { return nil, nil })
	})

	t.Run("empty registration panics", func(t *testing.T) {
		defer func() {
			if recover() == nil {
				t.Error("expected panic on empty name")
			}
		}()
		Register("", func([]byte) (Connector, error) { return nil, nil })
	})
}

func TestNewMaterial(t *testing.T) {
	certPEM, keyPEM, leaf := testkit.SelfSigned(t, "example.com")

	m, err := NewMaterial(certPEM, []byte("chain"), keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if m.Leaf.SerialNumber.Cmp(leaf.SerialNumber) != 0 {
		t.Error("parsed leaf does not match input")
	}
	full := string(m.FullChainPEM())
	if !strings.HasPrefix(full, string(certPEM)) || !strings.HasSuffix(full, "chain") {
		t.Error("FullChainPEM must be cert followed by chain")
	}
	if len(m.LeafSHA256()) != 64 {
		t.Errorf("LeafSHA256 = %q, want 64 hex chars", m.LeafSHA256())
	}

	if _, err := NewMaterial([]byte("not pem"), nil, nil); err == nil {
		t.Error("expected error for invalid cert PEM")
	}
	if _, err := NewMaterial(keyPEM, nil, nil); err == nil {
		t.Error("expected error for non-certificate PEM block")
	}
}
