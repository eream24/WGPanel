// Package store implements the persistent panel database (SQLite, WAL mode).
// All counters accumulated by the poller live here, so traffic statistics
// survive container restarts as long as the data directory is a volume.
package store

import (
	"database/sql"
	"fmt"
	"os"

	_ "modernc.org/sqlite"
)

// Store wraps the SQLite database.
type Store struct {
	DB *sql.DB
}

// Open opens (and creates) the panel database with WAL enabled.
// MaxOpenConns is pinned to 1 to avoid SQLITE_BUSY entirely; the panel's
// write load (one transaction per poll tick) is trivial.
func Open(path string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(10000)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	s := &Store{DB: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	// The DB contains EVERY private key and preshared key — it must never
	// be world-readable (SQLite default is 0644).
	hardenDBFiles(path)
	return s, nil
}

// hardenDBFiles forces 0600 on the database file and its WAL/SHM sidecars.
// Permissions are re-applied because SQLite may (re)create sidecar files.
func hardenDBFiles(path string) {
	for _, f := range []string{path, path + "-wal", path + "-shm"} {
		if fi, err := os.Stat(f); err == nil && fi.Mode().Perm() != 0o600 {
			_ = os.Chmod(f, 0o600)
		}
	}
}

// Close closes the database.
func (s *Store) Close() error { return s.DB.Close() }

// Checkpoint closes the WAL and folds it into the main DB file.
func (s *Store) Checkpoint() error {
	_, err := s.DB.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	return err
}

const schema = `
CREATE TABLE IF NOT EXISTS settings (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS interfaces (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        name        TEXT NOT NULL UNIQUE,
        device      TEXT NOT NULL UNIQUE,
        listen_port INTEGER NOT NULL DEFAULT 51820,
        private_key TEXT NOT NULL,
        public_key  TEXT NOT NULL,
        address     TEXT NOT NULL,
        address_v6  TEXT NOT NULL DEFAULT '',
        ipv4_cidr   TEXT NOT NULL DEFAULT '',
        mtu         INTEGER NOT NULL DEFAULT 0,
        is_awg      INTEGER NOT NULL DEFAULT 0,
        jc INTEGER NOT NULL DEFAULT 0,
        jmin INTEGER NOT NULL DEFAULT 0,
        jmax INTEGER NOT NULL DEFAULT 0,
        s1 INTEGER NOT NULL DEFAULT 0,
        s2 INTEGER NOT NULL DEFAULT 0,
        s3 INTEGER NOT NULL DEFAULT 0,
        s4 INTEGER NOT NULL DEFAULT 0,
        h1 TEXT NOT NULL DEFAULT '',
        h2 TEXT NOT NULL DEFAULT '',
        h3 TEXT NOT NULL DEFAULT '',
        h4 TEXT NOT NULL DEFAULT '',
        i1 TEXT NOT NULL DEFAULT '',
        i2 TEXT NOT NULL DEFAULT '',
        i3 TEXT NOT NULL DEFAULT '',
        i4 TEXT NOT NULL DEFAULT '',
        i5 TEXT NOT NULL DEFAULT '',
        pre_up   TEXT NOT NULL DEFAULT '',
        post_up  TEXT NOT NULL DEFAULT '',
        pre_down  TEXT NOT NULL DEFAULT '',
        post_down TEXT NOT NULL DEFAULT '',
        enabled    INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
        updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS peers (
        id                 INTEGER PRIMARY KEY AUTOINCREMENT,
        interface_id       INTEGER NOT NULL REFERENCES interfaces(id) ON DELETE CASCADE,
        name               TEXT NOT NULL,
        public_key         TEXT NOT NULL UNIQUE,
        private_key        TEXT NOT NULL DEFAULT '',
        preshared_key      TEXT NOT NULL DEFAULT '',
        allowed_ips        TEXT NOT NULL,
        client_allowed_ips TEXT NOT NULL DEFAULT '',
        ipv4_address       TEXT NOT NULL DEFAULT '',
        ipv6_address       TEXT NOT NULL DEFAULT '',
        endpoint           TEXT NOT NULL DEFAULT '',
        dns                TEXT NOT NULL DEFAULT '',
        keepalive          INTEGER NOT NULL DEFAULT 0,
        mtu                INTEGER NOT NULL DEFAULT 0,
        jc   INTEGER NOT NULL DEFAULT 0,
        jmin INTEGER NOT NULL DEFAULT 0,
        jmax INTEGER NOT NULL DEFAULT 0,
        i1 TEXT NOT NULL DEFAULT '',
        i2 TEXT NOT NULL DEFAULT '',
        i3 TEXT NOT NULL DEFAULT '',
        i4 TEXT NOT NULL DEFAULT '',
        i5 TEXT NOT NULL DEFAULT '',
        enabled        INTEGER NOT NULL DEFAULT 1,
        expires_at     TEXT NOT NULL DEFAULT '',
        quota_bytes    INTEGER NOT NULL DEFAULT 0,
        notes          TEXT NOT NULL DEFAULT '',
        rx_total       INTEGER NOT NULL DEFAULT 0,
        tx_total       INTEGER NOT NULL DEFAULT 0,
        last_rx_raw    INTEGER NOT NULL DEFAULT -1,
        last_tx_raw    INTEGER NOT NULL DEFAULT -1,
        live_rx        INTEGER NOT NULL DEFAULT 0,
        live_tx        INTEGER NOT NULL DEFAULT 0,
        speed_rx       INTEGER NOT NULL DEFAULT 0,
        speed_tx       INTEGER NOT NULL DEFAULT 0,
        last_handshake INTEGER NOT NULL DEFAULT 0,
        created_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
        updated_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE UNIQUE INDEX IF NOT EXISTS peers_iface_ipv4 ON peers(interface_id, ipv4_address) WHERE ipv4_address != '';

CREATE TABLE IF NOT EXISTS traffic_daily (
        peer_id INTEGER NOT NULL REFERENCES peers(id) ON DELETE CASCADE,
        day     TEXT NOT NULL,
        rx      INTEGER NOT NULL DEFAULT 0,
        tx      INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (peer_id, day)
);

CREATE TABLE IF NOT EXISTS events (
        id      INTEGER PRIMARY KEY AUTOINCREMENT,
        ts      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
        type    TEXT NOT NULL,
        peer_id INTEGER,
        message TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS events_ts ON events(id DESC);

CREATE TABLE IF NOT EXISTS admins (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        username      TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS sessions (
        token      TEXT PRIMARY KEY,
        admin_id   INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
        csrf       TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
);
`

func (s *Store) migrate() error {
	if _, err := s.DB.Exec(schema); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	// ---- schema versioning ----
	// Baseline (v1) is the schema above. Older databases were created
	// before versioning existed; they carry no user_version marker, so
	// they are treated as v1. Incremental migrations then run in order.
	var v int
	if err := s.DB.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if v == 0 {
		v = 1 // pre-versioning database (or fresh): baseline schema
	}
	// Self-heal: never trust the version stamp blindly. If a stamped
	// migration reports its change as missing (tampered database, a
	// backup restored from an older schema), rewind the effective
	// version so the change re-runs below.
	for _, m := range migrations {
		if m.applied == nil || m.version > v {
			continue
		}
		ok, err := s.checkApplied(m)
		if err != nil {
			return fmt.Errorf("verify migration %d: %w", m.version, err)
		}
		if !ok {
			v = m.version - 1
		}
	}
	for _, m := range migrations {
		if m.version <= v {
			continue
		}
		if err := s.runMigration(m); err != nil {
			return fmt.Errorf("migration %d: %w", m.version, err)
		}
		v = m.version
	}
	return nil
}

// checkApplied runs a migration's applied() guard in a short transaction.
func (s *Store) checkApplied(m migration) (bool, error) {
	tx, err := s.DB.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	return m.applied(tx)
}

// migration is one incremental schema step. applied (optional) reports
// whether the change is already present in the database — a crash guard:
// older panel versions executed the ALTER TABLE and the user_version stamp
// as two separate statements, so a crash in between left a database where
// the column exists but the version is still old. Without the guard the
// next start would re-run the ALTER and die on "duplicate column name".
type migration struct {
	version int
	sql     string
	applied func(tx *sql.Tx) (bool, error)
}

// runMigration applies one migration atomically: the schema change and the
// user_version stamp run inside ONE transaction, so the database can never
// end up half-migrated — a crash rolls both back together.
func (s *Store) runMigration(m migration) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	done := false
	if m.applied != nil {
		if done, err = m.applied(tx); err != nil {
			return fmt.Errorf("crash guard: %w", err)
		}
	}
	if !done {
		if _, err := tx.Exec(m.sql); err != nil {
			return err
		}
	}
	// user_version is a database-header field and participates in the
	// transaction (rolled back on crash, committed with the ALTER).
	if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", m.version)); err != nil {
		return err
	}
	return tx.Commit()
}

// txColumnExists reports whether table already carries column (crash guard).
func txColumnExists(tx *sql.Tx, table, column string) (bool, error) {
	rows, err := tx.Query(fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notnull, pk int
		var name, ctype string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}

// migrations runs in order after the baseline schema. NEVER edit or remove
// an entry; add new steps with the next free version number and always give
// them an applied() guard (v2 = per-user speed limit column).
var migrations = []migration{
	{
		version: 2,
		sql:     `ALTER TABLE peers ADD COLUMN speed_mbps INTEGER NOT NULL DEFAULT 0`,
		applied: func(tx *sql.Tx) (bool, error) { return txColumnExists(tx, "peers", "speed_mbps") },
	},
	{
		// v3 = AmneziaWG 3.x ("third line") parameters + one-time links
		// for the wg-easy compatible API.
		version: 3,
		sql: `
ALTER TABLE interfaces ADD COLUMN hpk               TEXT NOT NULL DEFAULT '';
ALTER TABLE interfaces ADD COLUMN cpad              TEXT NOT NULL DEFAULT '';
ALTER TABLE interfaces ADD COLUMN rekey_after_time  TEXT NOT NULL DEFAULT '';
ALTER TABLE interfaces ADD COLUMN rekey_timeout     TEXT NOT NULL DEFAULT '';
ALTER TABLE interfaces ADD COLUMN reject_after_time TEXT NOT NULL DEFAULT '';
ALTER TABLE interfaces ADD COLUMN keepalive_timeout TEXT NOT NULL DEFAULT '';
ALTER TABLE interfaces ADD COLUMN max_hs_attempts   TEXT NOT NULL DEFAULT '';
ALTER TABLE interfaces ADD COLUMN rand_trailers     INTEGER NOT NULL DEFAULT 0;
ALTER TABLE interfaces ADD COLUMN no_cookies        INTEGER NOT NULL DEFAULT 0;
ALTER TABLE peers ADD COLUMN cpad TEXT NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS one_time_links (
        token      TEXT PRIMARY KEY,
        peer_id    INTEGER NOT NULL REFERENCES peers(id) ON DELETE CASCADE,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS one_time_links_expiry ON one_time_links(expires_at);
`,
		applied: func(tx *sql.Tx) (bool, error) { return txColumnExists(tx, "interfaces", "hpk") },
	},
	{
		// v4 = per-user AmneziaWG 3.x CLIENT-side options: the five
		// randomized timers and a PersistentKeepalive range. They are
		// written only into that user's config (opt-in, old clients reject
		// unknown keys), never into the server conf.
		version: 4,
		sql: `
ALTER TABLE peers ADD COLUMN rekey_after_time   TEXT NOT NULL DEFAULT '';
ALTER TABLE peers ADD COLUMN rekey_timeout      TEXT NOT NULL DEFAULT '';
ALTER TABLE peers ADD COLUMN reject_after_time  TEXT NOT NULL DEFAULT '';
ALTER TABLE peers ADD COLUMN keepalive_timeout  TEXT NOT NULL DEFAULT '';
ALTER TABLE peers ADD COLUMN max_hs_attempts    TEXT NOT NULL DEFAULT '';
ALTER TABLE peers ADD COLUMN keepalive_range    TEXT NOT NULL DEFAULT '';
`,
		applied: func(tx *sql.Tx) (bool, error) { return txColumnExists(tx, "peers", "rekey_after_time") },
	},
}

// ---- one-time links (wg-easy compatible API) ----

// UpsertOneTimeLink stores a fresh one-time link token for a peer. Any
// previous token of the same peer is removed (one active link per peer,
// like wg-easy).
func (s *Store) UpsertOneTimeLink(peerID int64, token string, now, expires int64) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM one_time_links WHERE peer_id = ?`, peerID); err != nil {
		tx.Rollback()
		return err
	}
	if _, err := tx.Exec(`INSERT INTO one_time_links (token, peer_id, created_at, expires_at) VALUES (?,?,?,?)`,
		token, peerID, now, expires); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// GetOneTimeLink returns the peer id of a still-valid token ("" token or
// expired token → 0).
func (s *Store) GetOneTimeLink(token string, now int64) int64 {
	var peerID int64
	err := s.DB.QueryRow(`SELECT peer_id FROM one_time_links WHERE token = ? AND expires_at > ?`,
		token, now).Scan(&peerID)
	if err != nil {
		return 0
	}
	return peerID
}

// ConsumeOneTimeLink atomically invalidates a token and returns its peer id.
// It is the single-use guard of /cnf/{token}: the first successful download
// deletes the row, every later request (and a concurrent one) gets 0. The
// DELETE's affected-row count is the arbiter, so two simultaneous requests
// cannot both win the SELECT.
func (s *Store) ConsumeOneTimeLink(token string, now int64) int64 {
	var peerID int64
	err := s.DB.QueryRow(`SELECT peer_id FROM one_time_links WHERE token = ? AND expires_at > ?`,
		token, now).Scan(&peerID)
	if err != nil {
		return 0
	}
	res, err := s.DB.Exec(`DELETE FROM one_time_links WHERE token = ?`, token)
	if err != nil {
		return 0
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return 0 // consumed by a concurrent request
	}
	return peerID
}

// GetOneTimeLinkByPeer returns the token of a peer's active one-time link.
func (s *Store) GetOneTimeLinkByPeer(peerID int64, now int64) (string, int64) {
	var token string
	var exp int64
	err := s.DB.QueryRow(`SELECT token, expires_at FROM one_time_links WHERE peer_id = ? AND expires_at > ?`,
		peerID, now).Scan(&token, &exp)
	if err != nil {
		return "", 0
	}
	return token, exp
}

// CleanOneTimeLinks removes expired tokens.
func (s *Store) CleanOneTimeLinks(now int64) {
	_, _ = s.DB.Exec(`DELETE FROM one_time_links WHERE expires_at <= ?`, now)
}
