// Package acmeclient wraps lego: account management (including External
// Account Binding), challenge setup, certificate orders with ARI
// "replaces", and renewal info queries. Private keys are generated
// locally; only CSRs leave the process.
package acmeclient

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"time"

	"github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/acme/api"
	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/http01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns"
	"github.com/go-acme/lego/v4/registration"

	"github.com/feuerlord2/certfleet/internal/config"
	"github.com/feuerlord2/certfleet/internal/store"
)

type user struct {
	email string
	key   crypto.PrivateKey
	reg   *registration.Resource
}

func (u *user) GetEmail() string                        { return u.email }
func (u *user) GetRegistration() *registration.Resource { return u.reg }
func (u *user) GetPrivateKey() crypto.PrivateKey        { return u.key }

type Client struct {
	lego *lego.Client
	ca   *config.CA
}

// New returns a client for the CA, loading the ACME account from the
// store or registering a new one (with EAB when configured). Terms of
// service are agreed automatically, as is usual for headless clients.
func New(ca *config.CA, st *store.Store, logger *slog.Logger) (*Client, error) {
	acct, err := st.GetAccount(ca.Name)
	switch {
	case err == nil:
		return existingAccount(ca, acct)
	case errors.Is(err, store.ErrNotFound):
		return registerAccount(ca, st, logger)
	default:
		return nil, err
	}
}

func newLego(ca *config.CA, u *user) (*lego.Client, error) {
	cfg := lego.NewConfig(u)
	cfg.CADirURL = ca.Directory
	cfg.UserAgent = "certfleet"
	return lego.NewClient(cfg)
}

func existingAccount(ca *config.CA, acct *store.Account) (*Client, error) {
	key, err := certcrypto.ParsePEMPrivateKey(acct.KeyPEM)
	if err != nil {
		return nil, fmt.Errorf("account key for CA %q is corrupt: %w", ca.Name, err)
	}
	u := &user{
		email: acct.Email,
		key:   key,
		reg:   &registration.Resource{URI: acct.URI},
	}
	lc, err := newLego(ca, u)
	if err != nil {
		return nil, err
	}
	return &Client{lego: lc, ca: ca}, nil
}

func registerAccount(ca *config.CA, st *store.Store, logger *slog.Logger) (*Client, error) {
	key, err := certcrypto.GeneratePrivateKey(certcrypto.EC256)
	if err != nil {
		return nil, err
	}
	u := &user{email: ca.Email, key: key}
	lc, err := newLego(ca, u)
	if err != nil {
		return nil, err
	}

	var reg *registration.Resource
	if ca.EAB != nil {
		kid, err := config.EnvValue(ca.EAB.Kid)
		if err != nil {
			return nil, fmt.Errorf("CA %q eab.kid: %w", ca.Name, err)
		}
		hmac, err := config.EnvValue(ca.EAB.HMAC)
		if err != nil {
			return nil, fmt.Errorf("CA %q eab.hmac: %w", ca.Name, err)
		}
		reg, err = lc.Registration.RegisterWithExternalAccountBinding(registration.RegisterEABOptions{
			TermsOfServiceAgreed: true,
			Kid:                  kid,
			HmacEncoded:          hmac,
		})
		if err != nil {
			return nil, fmt.Errorf("registering account with EAB at %s: %w", ca.Directory, err)
		}
	} else {
		reg, err = lc.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, fmt.Errorf("registering account at %s: %w", ca.Directory, err)
		}
	}
	u.reg = reg

	eabKid := ""
	if ca.EAB != nil {
		eabKid = ca.EAB.Kid
	}
	if err := st.SaveAccount(&store.Account{
		Name:         ca.Name,
		DirectoryURL: ca.Directory,
		Email:        ca.Email,
		EABKid:       eabKid,
		KeyPEM:       certcrypto.PEMEncode(key),
		URI:          reg.URI,
	}); err != nil {
		return nil, fmt.Errorf("persisting account for CA %q: %w", ca.Name, err)
	}
	logger.Info("registered ACME account", "ca", ca.Name, "uri", reg.URI)
	return &Client{lego: lc, ca: ca}, nil
}

// SetupDNS01 configures the named lego DNS provider. Credential env vars
// referenced in the config are exported to the process environment first;
// certfleet operations run sequentially, so this cannot race.
func (c *Client) SetupDNS01(prov *config.DNSProvider) error {
	for envVar, ref := range prov.Credentials {
		val, err := config.EnvValue(ref)
		if err != nil {
			return fmt.Errorf("dns provider %q: credentials.%s: %w", prov.Name, envVar, err)
		}
		if err := os.Setenv(envVar, val); err != nil {
			return err
		}
	}
	p, err := dns.NewDNSChallengeProviderByName(prov.Provider)
	if err != nil {
		return fmt.Errorf("dns provider %q (%s): %w", prov.Name, prov.Provider, err)
	}
	// One challenge type at a time: certificates on the same CA may use
	// different challenges, and a leftover solver must not win.
	c.lego.Challenge.Remove(challenge.HTTP01)
	return c.lego.Challenge.SetDNS01Provider(p)
}

// SetupHTTP01 serves HTTP-01 challenges in-process on the given listen
// address (defaults to all interfaces, port 80).
func (c *Client) SetupHTTP01(listen string) error {
	iface, port := "", "80"
	if listen != "" {
		var err error
		iface, port, err = net.SplitHostPort(listen)
		if err != nil {
			return fmt.Errorf("http-01 listen %q must be host:port or :port: %w", listen, err)
		}
	}
	c.lego.Challenge.Remove(challenge.DNS01)
	return c.lego.Challenge.SetHTTP01Provider(http01.NewProviderServer(iface, port))
}

// Issued is the result of a successful order.
type Issued struct {
	CertPEM   []byte
	ChainPEM  []byte
	KeyPEM    []byte
	Leaf      *x509.Certificate
	Serial    string
	NotBefore time.Time
	NotAfter  time.Time
}

// Obtain orders a certificate with a freshly generated private key.
// replacesCertID links the order to the certificate it replaces (RFC 9773);
// if the CA rejects that linkage the order is retried once without it.
func (c *Client) Obtain(domains []string, keyType, replacesCertID string) (*Issued, error) {
	kt, err := keyTypeFor(keyType)
	if err != nil {
		return nil, err
	}
	key, err := certcrypto.GeneratePrivateKey(kt)
	if err != nil {
		return nil, err
	}
	req := certificate.ObtainRequest{
		Domains:        domains,
		PrivateKey:     key,
		Bundle:         true,
		ReplacesCertID: replacesCertID,
	}
	res, err := c.lego.Certificate.Obtain(req)
	if err != nil && replacesCertID != "" && replacesRejected(err) {
		req.ReplacesCertID = ""
		res, err = c.lego.Certificate.Obtain(req)
	}
	if err != nil {
		return nil, err
	}

	certPEM, chainPEM, leaf, err := splitBundle(res.Certificate)
	if err != nil {
		return nil, err
	}
	return &Issued{
		CertPEM:   certPEM,
		ChainPEM:  chainPEM,
		KeyPEM:    certcrypto.PEMEncode(key),
		Leaf:      leaf,
		Serial:    fmt.Sprintf("%x", leaf.SerialNumber),
		NotBefore: leaf.NotBefore,
		NotAfter:  leaf.NotAfter,
	}, nil
}

// replacesRejected detects a CA refusing the ARI replaces linkage (e.g.
// alreadyReplaced, RFC 9773 section 5), as opposed to a general order
// failure.
func replacesRejected(err error) bool {
	var pd *acme.ProblemDetails
	if errors.As(err, &pd) {
		if strings.Contains(pd.Type, "alreadyReplaced") || pd.HTTPStatus == 409 {
			return true
		}
	}
	return strings.Contains(err.Error(), "alreadyReplaced") || strings.Contains(err.Error(), "replaces")
}

// RenewalInfo queries the CA's ARI endpoint for the leaf. Returns
// ErrNoARI when the CA does not advertise one.
func (c *Client) RenewalInfo(leaf *x509.Certificate) (*certificate.RenewalInfoResponse, error) {
	return c.lego.Certificate.GetRenewalInfo(certificate.RenewalInfoRequest{Cert: leaf})
}

// ErrNoARI is returned by RenewalInfo when the CA does not support ARI.
var ErrNoARI = api.ErrNoARI

// ARICertID builds the RFC 9773 certificate identifier used in the
// replaces field.
func ARICertID(leaf *x509.Certificate) (string, error) {
	return certificate.MakeARICertID(leaf)
}

func keyTypeFor(name string) (certcrypto.KeyType, error) {
	switch name {
	case "ec256":
		return certcrypto.EC256, nil
	case "ec384":
		return certcrypto.EC384, nil
	case "rsa2048":
		return certcrypto.RSA2048, nil
	case "rsa3072":
		return certcrypto.RSA3072, nil
	case "rsa4096":
		return certcrypto.RSA4096, nil
	default:
		return "", fmt.Errorf("unsupported key type %q", name)
	}
}

// splitBundle separates a PEM bundle into the leaf and the rest of the
// chain, parsing the leaf.
func splitBundle(bundle []byte) (certPEM, chainPEM []byte, leaf *x509.Certificate, err error) {
	block, rest := pem.Decode(bundle)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, nil, nil, fmt.Errorf("CA returned a bundle without a leading certificate")
	}
	leaf, err = x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parsing issued certificate: %w", err)
	}
	certPEM = pem.EncodeToMemory(block)

	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type == "CERTIFICATE" {
			chainPEM = append(chainPEM, pem.EncodeToMemory(b)...)
		}
	}
	return certPEM, chainPEM, leaf, nil
}
