package store

import (
	"database/sql"
	"os"
	"time"
)

// ---- traffic accounting ----

// UpsertTraffic adds a delta to the daily rollup of a peer.
func (s *Store) UpsertTraffic(peerID int64, day string, drx, dtx int64) error {
	if drx == 0 && dtx == 0 {
		return nil
	}
	_, err := s.DB.Exec(`INSERT INTO traffic_daily(peer_id, day, rx, tx) VALUES(?,?,?,?)
                ON CONFLICT(peer_id, day) DO UPDATE SET rx = rx + excluded.rx, tx = tx + excluded.tx`,
		peerID, day, drx, dtx)
	return err
}

// MonthUsage returns rx+tx of a peer in a calendar month ("YYYY-MM").
func (s *Store) MonthUsage(peerID int64, ym string) (int64, error) {
	var n int64
	err := s.DB.QueryRow(`SELECT COALESCE(SUM(rx+tx),0) FROM traffic_daily
                WHERE peer_id = ? AND substr(day,1,7) = ?`, peerID, ym).Scan(&n)
	return n, err
}

// MonthTotalByInterface aggregates month usage of all peers of an interface.
func (s *Store) MonthTotalByInterface(ifaceID int64, ym string) (int64, error) {
	var n int64
	err := s.DB.QueryRow(`SELECT COALESCE(SUM(td.rx+td.tx),0)
                FROM traffic_daily td JOIN peers p ON p.id = td.peer_id
                WHERE p.interface_id = ? AND substr(td.day,1,7) = ?`, ifaceID, ym).Scan(&n)
	return n, err
}

// TotalsByInterface returns lifetime rx/tx sums of an interface's peers.
func (s *Store) TotalsByInterface(ifaceID int64) (rx, tx int64, err error) {
	err = s.DB.QueryRow(`SELECT COALESCE(SUM(rx_total),0), COALESCE(SUM(tx_total),0)
                FROM peers WHERE interface_id = ?`, ifaceID).Scan(&rx, &tx)
	return
}

// DayPoint is one aggregated day of traffic.
type DayPoint struct {
	Day string
	Rx  int64
	Tx  int64
}

func scanDayPoints(rows *sql.Rows) ([]DayPoint, error) {
	var out []DayPoint
	for rows.Next() {
		var d DayPoint
		if err := rows.Scan(&d.Day, &d.Rx, &d.Tx); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// DailySeriesByInterface aggregates daily traffic of all peers of an interface.
func (s *Store) DailySeriesByInterface(ifaceID int64, since string) ([]DayPoint, error) {
	rows, err := s.DB.Query(`SELECT td.day, SUM(td.rx), SUM(td.tx)
                FROM traffic_daily td JOIN peers p ON p.id = td.peer_id
                WHERE p.interface_id = ? AND td.day >= ?
                GROUP BY td.day ORDER BY td.day`, ifaceID, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanDayPoints(rows)
}

// DailySeriesByPeer returns the daily traffic of one peer.
func (s *Store) DailySeriesByPeer(peerID int64, since string) ([]DayPoint, error) {
	rows, err := s.DB.Query(`SELECT day, rx, tx FROM traffic_daily
                WHERE peer_id = ? AND day >= ? ORDER BY day`, peerID, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanDayPoints(rows)
}

// FillDays inserts zero points for days without traffic so charts are continuous.
func FillDays(pts []DayPoint, days int, today time.Time) []DayPoint {
	idx := map[string]DayPoint{}
	for _, p := range pts {
		idx[p.Day] = p
	}
	var out []DayPoint
	start := today.AddDate(0, 0, -(days - 1))
	for i := 0; i < days; i++ {
		day := start.AddDate(0, 0, i).Format("2006-01-02")
		if p, ok := idx[day]; ok {
			out = append(out, p)
		} else {
			out = append(out, DayPoint{Day: day})
		}
	}
	return out
}

// PruneTrafficOlderThan deletes daily rollups older than the given day (YYYY-MM-DD).
func (s *Store) PruneTrafficOlderThan(day string) (int64, error) {
	res, err := s.DB.Exec(`DELETE FROM traffic_daily WHERE day < ?`, day)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ---- events ----

// Event is an audit log entry.
type Event struct {
	ID      int64
	TS      string
	Type    string
	PeerID  int64
	Message string
}

// InsertEvent appends an audit entry. peerID 0 means "no peer".
func (s *Store) InsertEvent(typ string, peerID int64, msg string) {
	pid := any(peerID)
	if peerID == 0 {
		pid = nil
	}
	_, _ = s.DB.Exec(`INSERT INTO events(type, peer_id, message) VALUES(?,?,?)`, typ, pid, msg)
}

// RecentEvents returns the newest events (limit n).
func (s *Store) RecentEvents(n int) ([]Event, error) {
	rows, err := s.DB.Query(`SELECT id, ts, type, COALESCE(peer_id,0), message FROM events ORDER BY id DESC LIMIT ?`, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		if err := rows.Scan(&e.ID, &e.TS, &e.Type, &e.PeerID, &e.Message); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ---- admins ----

// Admin is a panel administrator.
type Admin struct {
	ID           int64
	Username     string
	PasswordHash string
	CreatedAt    string
}

// CountAdmins returns the number of admin accounts.
func (s *Store) CountAdmins() (int64, error) {
	var n int64
	err := s.DB.QueryRow(`SELECT COUNT(*) FROM admins`).Scan(&n)
	return n, err
}

// CreateAdmin adds an admin account.
func (s *Store) CreateAdmin(username, passwordHash string) (int64, error) {
	res, err := s.DB.Exec(`INSERT INTO admins(username, password_hash) VALUES(?,?)`, username, passwordHash)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetAdminByUsername loads an admin account.
func (s *Store) GetAdminByUsername(username string) (*Admin, error) {
	a := &Admin{}
	err := s.DB.QueryRow(`SELECT id, username, password_hash, created_at FROM admins WHERE username = ?`, username).
		Scan(&a.ID, &a.Username, &a.PasswordHash, &a.CreatedAt)
	if err != nil {
		return nil, err
	}
	return a, nil
}

// GetAdminByID loads an admin account by id.
func (s *Store) GetAdminByID(id int64) (*Admin, error) {
	a := &Admin{}
	err := s.DB.QueryRow(`SELECT id, username, password_hash, created_at FROM admins WHERE id = ?`, id).
		Scan(&a.ID, &a.Username, &a.PasswordHash, &a.CreatedAt)
	if err != nil {
		return nil, err
	}
	return a, nil
}

// UpdateAdminPassword replaces an admin's password hash.
func (s *Store) UpdateAdminPassword(id int64, hash string) error {
	_, err := s.DB.Exec(`UPDATE admins SET password_hash = ? WHERE id = ?`, hash, id)
	return err
}

// ---- sessions ----

// Session is a server-side login session.
type Session struct {
	Token     string
	AdminID   int64
	CSRF      string
	CreatedAt int64
	ExpiresAt int64
}

// CreateSession stores a new session.
func (s *Store) CreateSession(token string, adminID int64, csrf string, ttl time.Duration) error {
	now := time.Now().Unix()
	_, err := s.DB.Exec(`INSERT INTO sessions(token, admin_id, csrf, created_at, expires_at) VALUES(?,?,?,?,?)`,
		token, adminID, csrf, now, now+int64(ttl.Seconds()))
	return err
}

// GetSession loads a live session.
func (s *Store) GetSession(token string) (*Session, error) {
	sess := &Session{}
	err := s.DB.QueryRow(`SELECT token, admin_id, csrf, created_at, expires_at FROM sessions WHERE token = ?`, token).
		Scan(&sess.Token, &sess.AdminID, &sess.CSRF, &sess.CreatedAt, &sess.ExpiresAt)
	if err != nil {
		return nil, err
	}
	return sess, nil
}

// DeleteSession removes a session (logout).
func (s *Store) DeleteSession(token string) error {
	_, err := s.DB.Exec(`DELETE FROM sessions WHERE token = ?`, token)
	return err
}

// CleanSessions removes expired sessions.
func (s *Store) CleanSessions() error {
	_, err := s.DB.Exec(`DELETE FROM sessions WHERE expires_at < strftime('%s','now')`)
	return err
}

// BackupTo writes a consistent copy of the database to destPath using VACUUM INTO.
func (s *Store) BackupTo(destPath string) error {
	// destPath is generated server-side; quoted with single quotes (no user input).
	if _, err := os.Stat(destPath); err == nil {
		os.Remove(destPath)
	}
	_, err := s.DB.Exec(`VACUUM INTO '` + destPath + `'`)
	return err
}

// DeleteOtherSessions revokes every session of an admin except the current one
// (used after a password change).
func (s *Store) DeleteOtherSessions(adminID int64, keepToken string) error {
	_, err := s.DB.Exec(`DELETE FROM sessions WHERE admin_id = ? AND token <> ?`, adminID, keepToken)
	return err
}
