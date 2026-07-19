// Package connector defines the deployment interface certfleet core uses
// and a registry so vendor connectors can be added without touching core.
package connector

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"sort"
	"sync"
)

// Material is the certificate bundle handed to a connector for deployment.
type Material struct {
	CertPEM  []byte // leaf only
	ChainPEM []byte // intermediates
	KeyPEM   []byte
	Leaf     *x509.Certificate
}

func (m Material) FullChainPEM() []byte {
	out := make([]byte, 0, len(m.CertPEM)+len(m.ChainPEM))
	out = append(out, m.CertPEM...)
	out = append(out, m.ChainPEM...)
	return out
}

// LeafSHA256 is the hex SHA-256 of the leaf's DER encoding, used to match
// a served certificate against the deployed one.
func (m Material) LeafSHA256() string {
	sum := sha256.Sum256(m.Leaf.Raw)
	return hex.EncodeToString(sum[:])
}

// NewMaterial parses the leaf out of certPEM and assembles a Material.
func NewMaterial(certPEM, chainPEM, keyPEM []byte) (Material, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return Material{}, fmt.Errorf("cert PEM does not start with a CERTIFICATE block")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return Material{}, fmt.Errorf("parsing leaf certificate: %w", err)
	}
	return Material{CertPEM: certPEM, ChainPEM: chainPEM, KeyPEM: keyPEM, Leaf: leaf}, nil
}

type Connector interface {
	// Name returns the connector type name it was registered under.
	Name() string
	// Deploy installs the material on the target and triggers a reload if
	// anything changed. Deploy must be idempotent.
	Deploy(ctx context.Context, m Material) error
	// Verify confirms the target is actually serving the deployed
	// certificate.
	Verify(ctx context.Context, m Material) error
}

// Factory builds a connector from the raw YAML subtree of one deploy target.
type Factory func(targetCfg []byte) (Connector, error)

var (
	mu        sync.RWMutex
	factories = map[string]Factory{}
)

// Register makes a connector type available under name. It panics on
// duplicate registration, which is a programming error.
func Register(name string, f Factory) {
	mu.Lock()
	defer mu.Unlock()
	if name == "" || f == nil {
		panic("connector: Register called with empty name or nil factory")
	}
	if _, dup := factories[name]; dup {
		panic("connector: Register called twice for " + name)
	}
	factories[name] = f
}

// New builds a connector of the given type from its target configuration.
func New(name string, targetCfg []byte) (Connector, error) {
	mu.RLock()
	f, ok := factories[name]
	mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("unknown connector %q (available: %v)", name, Names())
	}
	return f(targetCfg)
}

func Names() []string {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]string, 0, len(factories))
	for n := range factories {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
