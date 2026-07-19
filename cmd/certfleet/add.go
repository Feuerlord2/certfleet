package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/feuerlord2/certfleet/internal/config"
)

// cmdAdd scaffolds a certificate definition as a certs.d/ drop-in instead
// of editing the operator's main config file (comments survive).
func (a *app) cmdAdd(args []string) int {
	fs := a.flagSet("add")
	var (
		name      = fs.String("name", "", "certificate name (required)")
		ca        = fs.String("ca", "", "CA name from the acme section (required)")
		domains   = fs.String("domains", "", "comma-separated domain list (required)")
		keyType   = fs.String("key-type", "ec256", "ec256, ec384, rsa2048, rsa3072, rsa4096")
		challenge = fs.String("challenge", "dns-01", "dns-01 or http-01")
		dnsRef    = fs.String("dns", "", "DNS provider name from the dns section (required for dns-01)")
	)
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if err := a.setupLogger(); err != nil {
		return a.fail(usageError{err})
	}
	if *name == "" || *ca == "" || *domains == "" {
		return a.fail(usageError{fmt.Errorf("add requires -name, -ca, and -domains")})
	}
	if *challenge == "dns-01" && *dnsRef == "" {
		return a.fail(usageError{fmt.Errorf("dns-01 requires -dns naming a configured provider")})
	}
	if *challenge != "dns-01" && *challenge != "http-01" {
		return a.fail(usageError{fmt.Errorf("challenge must be dns-01 or http-01")})
	}

	domainList := strings.Split(*domains, ",")
	for i := range domainList {
		domainList[i] = strings.TrimSpace(domainList[i])
	}

	dir := filepath.Join(filepath.Dir(a.cfgPath), config.DropinDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return a.fail(err)
	}
	path := filepath.Join(dir, *name+".yaml")
	if _, err := os.Stat(path); err == nil {
		return a.fail(fmt.Errorf("%s already exists, not overwriting", path))
	}

	var b strings.Builder
	fmt.Fprintf(&b, "certificates:\n")
	fmt.Fprintf(&b, "  - name: %s\n", *name)
	fmt.Fprintf(&b, "    ca: %s\n", *ca)
	fmt.Fprintf(&b, "    domains: [%s]\n", strings.Join(domainList, ", "))
	fmt.Fprintf(&b, "    key_type: %s\n", *keyType)
	if *challenge == "dns-01" {
		fmt.Fprintf(&b, "    challenge: {type: dns-01, dns: %s}\n", *dnsRef)
	} else {
		fmt.Fprintf(&b, "    challenge: {type: http-01}   # add listen: \":80\" to change the port\n")
	}
	b.WriteString(`    deploy: []
    # Replace the empty list above with targets, for example:
    # deploy:
    #   - connector: local
    #     files: {fullchain: /etc/nginx/certs/` + *name + `.pem, key: /etc/nginx/certs/` + *name + `.key}
    #     reload: systemctl reload nginx
    #     verify: {address: "127.0.0.1:443"}
    #   - connector: ssh
    #     host: lb1.internal
    #     user: certdeploy
    #     key_file: /etc/certfleet/id_ed25519
    #     known_hosts: /etc/certfleet/known_hosts
    #     files: {bundle: /etc/haproxy/certs/` + *name + `.pem}
    #     reload: systemctl reload haproxy
    #     verify: {address: "` + domainList[0] + `:443"}
`)

	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		return a.fail(err)
	}
	fmt.Fprintf(a.stdout, "created %s\n", path)

	if _, err := config.Load(a.cfgPath); err != nil {
		fmt.Fprintf(a.stderr, "certfleet: warning: configuration does not validate yet: %v\n", err)
		return exitFailure
	}
	fmt.Fprintf(a.stdout, "edit it to add deploy targets, then run: certfleet issue %s\n", *name)
	return exitOK
}
