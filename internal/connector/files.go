package connector

import (
	"fmt"
	"os"
	"strconv"
)

// PlannedFile is one file a connector intends to install on a target.
type PlannedFile struct {
	Path    string
	Content []byte
	Mode    os.FileMode
}

// fileRoles maps a files: key to whether that file contains key material
// (and therefore gets the key mode instead of the cert mode).
var fileRoles = map[string]bool{
	"cert":      false,
	"chain":     false,
	"fullchain": false,
	"key":       true,
	// bundle is fullchain + key concatenated in one file (HAProxy style).
	"bundle": true,
}

// ValidateFileRoles checks a connector's files: map for unknown roles and
// non-absolute paths.
func ValidateFileRoles(files map[string]string) error {
	if len(files) == 0 {
		return fmt.Errorf("files must map at least one of cert, chain, fullchain, key, bundle to a path")
	}
	for role, path := range files {
		if _, ok := fileRoles[role]; !ok {
			return fmt.Errorf("unknown files key %q (want cert, chain, fullchain, key, or bundle)", role)
		}
		if len(path) == 0 || path[0] != '/' {
			return fmt.Errorf("files.%s: %q is not an absolute path", role, path)
		}
	}
	return nil
}

// PlanFiles resolves a files: map against the material being deployed.
func PlanFiles(files map[string]string, m Material, certMode, keyMode os.FileMode) []PlannedFile {
	content := map[string][]byte{
		"cert":      m.CertPEM,
		"chain":     m.ChainPEM,
		"fullchain": m.FullChainPEM(),
		"key":       m.KeyPEM,
		"bundle":    append(m.FullChainPEM(), m.KeyPEM...),
	}
	var out []PlannedFile
	for role, path := range files {
		mode := certMode
		if fileRoles[role] {
			mode = keyMode
		}
		out = append(out, PlannedFile{Path: path, Content: content[role], Mode: mode})
	}
	return out
}

// ParseMode parses an octal mode string like "0640", or returns def when
// the string is empty.
func ParseMode(s string, def os.FileMode) (os.FileMode, error) {
	if s == "" {
		return def, nil
	}
	n, err := strconv.ParseUint(s, 8, 32)
	if err != nil {
		return 0, fmt.Errorf("%q is not an octal mode like \"0640\"", s)
	}
	return os.FileMode(n), nil
}
