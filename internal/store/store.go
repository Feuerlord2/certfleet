// Package store persists certfleet state in a single SQLite file:
// ACME accounts, certificates (including key material, see the threat
// model in ARCHITECTURE.md), and the append-only renewal and deployment
// history that forms the audit trail.
package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

type Store struct {
	db *sql.DB
}

var ErrNotFound = errors.New("not found")

// Open opens or creates the state database. The file and its parent
// directory are created with restrictive permissions because the database
// contains private keys.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()

	dsn := "file:" + url.PathEscape(path) +
		"?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(FULL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

var migrations = []string{`
CREATE TABLE accounts (
	id            INTEGER PRIMARY KEY,
	name          TEXT NOT NULL UNIQUE,
	directory_url TEXT NOT NULL,
	email         TEXT NOT NULL,
	eab_kid       TEXT NOT NULL DEFAULT '',
	key_pem       BLOB NOT NULL,
	uri           TEXT NOT NULL,
	created_at    TEXT NOT NULL
);
CREATE TABLE certificates (
	id               INTEGER PRIMARY KEY,
	name             TEXT NOT NULL UNIQUE,
	account_name     TEXT NOT NULL,
	domains          TEXT NOT NULL,
	key_type         TEXT NOT NULL,
	cert_pem         BLOB,
	chain_pem        BLOB,
	key_pem          BLOB,
	serial           TEXT NOT NULL DEFAULT '',
	not_before       TEXT,
	not_after        TEXT,
	ari_window_start TEXT,
	ari_window_end   TEXT,
	ari_next_check   TEXT,
	renew_at         TEXT,
	updated_at       TEXT NOT NULL
);
CREATE TABLE renewals (
	id            INTEGER PRIMARY KEY,
	cert_name     TEXT NOT NULL,
	trigger_kind  TEXT NOT NULL,
	started_at    TEXT NOT NULL,
	finished_at   TEXT,
	success       INTEGER NOT NULL DEFAULT 0,
	error         TEXT NOT NULL DEFAULT '',
	old_serial    TEXT NOT NULL DEFAULT '',
	new_serial    TEXT NOT NULL DEFAULT '',
	new_not_after TEXT
);
CREATE INDEX renewals_cert ON renewals(cert_name, started_at);
CREATE TABLE deployments (
	id           INTEGER PRIMARY KEY,
	renewal_id   INTEGER,
	cert_name    TEXT NOT NULL,
	target       TEXT NOT NULL,
	connector    TEXT NOT NULL,
	started_at   TEXT NOT NULL,
	finished_at  TEXT,
	success      INTEGER NOT NULL DEFAULT 0,
	error        TEXT NOT NULL DEFAULT '',
	verified     INTEGER NOT NULL DEFAULT 0,
	verify_error TEXT NOT NULL DEFAULT '',
	leaf_sha256  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX deployments_cert ON deployments(cert_name, target, started_at);
`}

func (s *Store) migrate() error {
	var version int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	for i := version; i < len(migrations); i++ {
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(migrations[i]); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
		if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", i+1)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

type Account struct {
	Name         string
	DirectoryURL string
	Email        string
	EABKid       string
	KeyPEM       []byte
	URI          string
	CreatedAt    time.Time
}

type Certificate struct {
	Name           string
	AccountName    string
	Domains        []string
	KeyType        string
	CertPEM        []byte
	ChainPEM       []byte
	KeyPEM         []byte
	Serial         string
	NotBefore      time.Time
	NotAfter       time.Time
	ARIWindowStart *time.Time
	ARIWindowEnd   *time.Time
	ARINextCheck   *time.Time
	RenewAt        *time.Time
	UpdatedAt      time.Time
}

// Issued reports whether certificate material is present.
func (c *Certificate) Issued() bool { return len(c.CertPEM) > 0 }

type Renewal struct {
	ID          int64
	CertName    string
	Trigger     string
	StartedAt   time.Time
	FinishedAt  *time.Time
	Success     bool
	Error       string
	OldSerial   string
	NewSerial   string
	NewNotAfter *time.Time
}

type Deployment struct {
	ID          int64
	RenewalID   *int64
	CertName    string
	Target      string
	Connector   string
	StartedAt   time.Time
	FinishedAt  *time.Time
	Success     bool
	Error       string
	Verified    bool
	VerifyError string
	LeafSHA256  string
}

const timeFormat = time.RFC3339

func fmtTime(t time.Time) string { return t.UTC().Format(timeFormat) }

func fmtTimePtr(t *time.Time) any {
	if t == nil {
		return nil
	}
	return fmtTime(*t)
}

func parseTime(s string) (time.Time, error) { return time.Parse(timeFormat, s) }

func parseTimePtr(ns sql.NullString) (*time.Time, error) {
	if !ns.Valid || ns.String == "" {
		return nil, nil
	}
	t, err := parseTime(ns.String)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (s *Store) SaveAccount(a *Account) error {
	_, err := s.db.Exec(`
		INSERT INTO accounts (name, directory_url, email, eab_kid, key_pem, uri, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET
			directory_url = excluded.directory_url,
			email = excluded.email,
			eab_kid = excluded.eab_kid,
			uri = excluded.uri`,
		a.Name, a.DirectoryURL, a.Email, a.EABKid, a.KeyPEM, a.URI, fmtTime(time.Now()))
	return err
}

func (s *Store) GetAccount(name string) (*Account, error) {
	a := &Account{}
	var createdAt string
	err := s.db.QueryRow(`
		SELECT name, directory_url, email, eab_kid, key_pem, uri, created_at
		FROM accounts WHERE name = ?`, name).
		Scan(&a.Name, &a.DirectoryURL, &a.Email, &a.EABKid, &a.KeyPEM, &a.URI, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if a.CreatedAt, err = parseTime(createdAt); err != nil {
		return nil, err
	}
	return a, nil
}

// EnsureCertificate creates the certificate row if it does not exist yet
// and keeps account/domains/key_type in sync with the configuration.
func (s *Store) EnsureCertificate(name, accountName string, domains []string, keyType string) error {
	dj, err := json.Marshal(domains)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`
		INSERT INTO certificates (name, account_name, domains, key_type, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET
			account_name = excluded.account_name,
			domains = excluded.domains,
			key_type = excluded.key_type`,
		name, accountName, string(dj), keyType, fmtTime(time.Now()))
	return err
}

// SaveIssued stores newly issued certificate material and resets all
// renewal scheduling state, which belongs to the previous certificate.
func (s *Store) SaveIssued(name string, certPEM, chainPEM, keyPEM []byte, serial string, notBefore, notAfter time.Time) error {
	res, err := s.db.Exec(`
		UPDATE certificates SET
			cert_pem = ?, chain_pem = ?, key_pem = ?, serial = ?,
			not_before = ?, not_after = ?,
			ari_window_start = NULL, ari_window_end = NULL, ari_next_check = NULL,
			renew_at = NULL, updated_at = ?
		WHERE name = ?`,
		certPEM, chainPEM, keyPEM, serial, fmtTime(notBefore), fmtTime(notAfter),
		fmtTime(time.Now()), name)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) SetRenewAt(name string, renewAt time.Time) error {
	_, err := s.db.Exec(`UPDATE certificates SET renew_at = ?, updated_at = ? WHERE name = ?`,
		fmtTime(renewAt), fmtTime(time.Now()), name)
	return err
}

func (s *Store) SetARI(name string, windowStart, windowEnd *time.Time, nextCheck time.Time, renewAt *time.Time) error {
	_, err := s.db.Exec(`
		UPDATE certificates SET
			ari_window_start = ?, ari_window_end = ?, ari_next_check = ?, renew_at = ?, updated_at = ?
		WHERE name = ?`,
		fmtTimePtr(windowStart), fmtTimePtr(windowEnd), fmtTime(nextCheck), fmtTimePtr(renewAt),
		fmtTime(time.Now()), name)
	return err
}

func (s *Store) GetCertificate(name string) (*Certificate, error) {
	row := s.db.QueryRow(`
		SELECT name, account_name, domains, key_type, cert_pem, chain_pem, key_pem, serial,
		       not_before, not_after, ari_window_start, ari_window_end, ari_next_check,
		       renew_at, updated_at
		FROM certificates WHERE name = ?`, name)
	c, err := scanCertificate(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return c, err
}

func (s *Store) ListCertificates() ([]*Certificate, error) {
	rows, err := s.db.Query(`
		SELECT name, account_name, domains, key_type, cert_pem, chain_pem, key_pem, serial,
		       not_before, not_after, ari_window_start, ari_window_end, ari_next_check,
		       renew_at, updated_at
		FROM certificates ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Certificate
	for rows.Next() {
		c, err := scanCertificate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

type scanner interface {
	Scan(dest ...any) error
}

func scanCertificate(row scanner) (*Certificate, error) {
	c := &Certificate{}
	var domains, updatedAt string
	var notBefore, notAfter, ariStart, ariEnd, ariNext, renewAt sql.NullString
	err := row.Scan(&c.Name, &c.AccountName, &domains, &c.KeyType,
		&c.CertPEM, &c.ChainPEM, &c.KeyPEM, &c.Serial,
		&notBefore, &notAfter, &ariStart, &ariEnd, &ariNext, &renewAt, &updatedAt)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(domains), &c.Domains); err != nil {
		return nil, err
	}
	if nb, err := parseTimePtr(notBefore); err != nil {
		return nil, err
	} else if nb != nil {
		c.NotBefore = *nb
	}
	if na, err := parseTimePtr(notAfter); err != nil {
		return nil, err
	} else if na != nil {
		c.NotAfter = *na
	}
	if c.ARIWindowStart, err = parseTimePtr(ariStart); err != nil {
		return nil, err
	}
	if c.ARIWindowEnd, err = parseTimePtr(ariEnd); err != nil {
		return nil, err
	}
	if c.ARINextCheck, err = parseTimePtr(ariNext); err != nil {
		return nil, err
	}
	if c.RenewAt, err = parseTimePtr(renewAt); err != nil {
		return nil, err
	}
	if c.UpdatedAt, err = parseTime(updatedAt); err != nil {
		return nil, err
	}
	return c, nil
}

func (s *Store) StartRenewal(certName, trigger, oldSerial string) (int64, error) {
	res, err := s.db.Exec(`
		INSERT INTO renewals (cert_name, trigger_kind, started_at, old_serial)
		VALUES (?, ?, ?, ?)`,
		certName, trigger, fmtTime(time.Now()), oldSerial)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) FinishRenewal(id int64, success bool, errMsg, newSerial string, newNotAfter *time.Time) error {
	_, err := s.db.Exec(`
		UPDATE renewals SET finished_at = ?, success = ?, error = ?, new_serial = ?, new_not_after = ?
		WHERE id = ?`,
		fmtTime(time.Now()), boolInt(success), errMsg, newSerial, fmtTimePtr(newNotAfter), id)
	return err
}

func (s *Store) RecordDeployment(d *Deployment) error {
	var renewalID any
	if d.RenewalID != nil {
		renewalID = *d.RenewalID
	}
	_, err := s.db.Exec(`
		INSERT INTO deployments (renewal_id, cert_name, target, connector, started_at,
			finished_at, success, error, verified, verify_error, leaf_sha256)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		renewalID, d.CertName, d.Target, d.Connector, fmtTime(d.StartedAt),
		fmtTimePtr(d.FinishedAt), boolInt(d.Success), d.Error,
		boolInt(d.Verified), d.VerifyError, d.LeafSHA256)
	return err
}

// LatestDeployment returns the most recent deployment record for a
// certificate/target pair, or ErrNotFound.
func (s *Store) LatestDeployment(certName, target string) (*Deployment, error) {
	row := s.db.QueryRow(`
		SELECT id, renewal_id, cert_name, target, connector, started_at, finished_at,
		       success, error, verified, verify_error, leaf_sha256
		FROM deployments WHERE cert_name = ? AND target = ?
		ORDER BY id DESC LIMIT 1`, certName, target)
	d, err := scanDeployment(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return d, err
}

// ListRenewals returns up to limit renewal records for a certificate,
// newest first.
func (s *Store) ListRenewals(certName string, limit int) ([]*Renewal, error) {
	rows, err := s.db.Query(`
		SELECT id, cert_name, trigger_kind, started_at, finished_at, success, error,
		       old_serial, new_serial, new_not_after
		FROM renewals WHERE cert_name = ?
		ORDER BY id DESC LIMIT ?`, certName, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Renewal
	for rows.Next() {
		r, err := scanRenewal(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListDeployments returns up to limit deployment records for a
// certificate across all targets, newest first.
func (s *Store) ListDeployments(certName string, limit int) ([]*Deployment, error) {
	rows, err := s.db.Query(`
		SELECT id, renewal_id, cert_name, target, connector, started_at, finished_at,
		       success, error, verified, verify_error, leaf_sha256
		FROM deployments WHERE cert_name = ?
		ORDER BY id DESC LIMIT ?`, certName, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Deployment
	for rows.Next() {
		d, err := scanDeployment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func scanRenewal(row scanner) (*Renewal, error) {
	r := &Renewal{}
	var startedAt string
	var finishedAt, newNotAfter sql.NullString
	var success int
	err := row.Scan(&r.ID, &r.CertName, &r.Trigger, &startedAt, &finishedAt, &success, &r.Error,
		&r.OldSerial, &r.NewSerial, &newNotAfter)
	if err != nil {
		return nil, err
	}
	if r.StartedAt, err = parseTime(startedAt); err != nil {
		return nil, err
	}
	if r.FinishedAt, err = parseTimePtr(finishedAt); err != nil {
		return nil, err
	}
	if r.NewNotAfter, err = parseTimePtr(newNotAfter); err != nil {
		return nil, err
	}
	r.Success = success != 0
	return r, nil
}

func scanDeployment(row scanner) (*Deployment, error) {
	d := &Deployment{}
	var renewalID sql.NullInt64
	var startedAt string
	var finishedAt sql.NullString
	var success, verified int
	err := row.Scan(&d.ID, &renewalID, &d.CertName, &d.Target, &d.Connector, &startedAt, &finishedAt,
		&success, &d.Error, &verified, &d.VerifyError, &d.LeafSHA256)
	if err != nil {
		return nil, err
	}
	if renewalID.Valid {
		d.RenewalID = &renewalID.Int64
	}
	if d.StartedAt, err = parseTime(startedAt); err != nil {
		return nil, err
	}
	if d.FinishedAt, err = parseTimePtr(finishedAt); err != nil {
		return nil, err
	}
	d.Success = success != 0
	d.Verified = verified != 0
	return d, nil
}

// LatestRenewal returns the most recent renewal record for a certificate,
// or ErrNotFound.
func (s *Store) LatestRenewal(certName string) (*Renewal, error) {
	row := s.db.QueryRow(`
		SELECT id, cert_name, trigger_kind, started_at, finished_at, success, error,
		       old_serial, new_serial, new_not_after
		FROM renewals WHERE cert_name = ?
		ORDER BY id DESC LIMIT 1`, certName)
	r, err := scanRenewal(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return r, err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
