package store

import (
	"cmp"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"
)

// Peer mirrors the peers table.
type Peer struct {
	ID                 int64
	InterfaceID        int64
	Name               string
	PublicKey          string
	PrivateKey         string
	PresharedKey       string
	AllowedIPs         string
	ClientAllowedIPs   string
	IPv4Address        string
	IPv6Address        string
	Endpoint           string
	Dns                string
	Keepalive          int
	MTU                int
	Jc, Jmin, Jmax     int
	I1, I2, I3, I4, I5 string
	Cpad               string // per-user ContentPaddingAddition (AWG 3, client-side; empty = inherit/off)
	// Per-user AmneziaWG 3.x CLIENT-side options. Empty = not written into
	// the client config. They never need to match the server; the admin opts
	// in per user because old client apps reject unknown keys.
	RekeyAfterTime   string // seconds, number or "lo-hi"
	RekeyTimeout     string // seconds, number or "lo-hi"
	RejectAfterTime  string // seconds, number or "lo-hi"
	KeepaliveTimeout string // seconds, number or "lo-hi"
	MaxHsAttempts    string // MaxHandshakeAttempts, number or "lo-hi"
	KeepaliveRange   string // PersistentKeepalive as "lo-hi" (AWG 3.1+ clients only)
	SpeedMbps        int    // per-user speed limit in Mbit/s, 0 = unlimited
	Enabled          int
	ExpiresAt        string
	QuotaBytes       int64
	Notes            string
	RxTotal          int64
	TxTotal          int64
	LastRxRaw        int64
	LastTxRaw        int64
	LiveRx           int64
	LiveTx           int64
	SpeedRx          int64
	SpeedTx          int64
	LastHandshake    int64
	CreatedAt        string
	UpdatedAt        string
}

const peerCols = `id, interface_id, name, public_key, private_key, preshared_key,
        allowed_ips, client_allowed_ips, ipv4_address, ipv6_address, endpoint, dns, keepalive, mtu,
        jc, jmin, jmax, i1, i2, i3, i4, i5, cpad,
        rekey_after_time, rekey_timeout, reject_after_time, keepalive_timeout, max_hs_attempts, keepalive_range,
        speed_mbps,
        enabled, expires_at, quota_bytes, notes,
        rx_total, tx_total, last_rx_raw, last_tx_raw, live_rx, live_tx, speed_rx, speed_tx,
        last_handshake, created_at, updated_at`

func scanPeer(row interface{ Scan(...any) error }) (*Peer, error) {
	var p Peer
	err := row.Scan(&p.ID, &p.InterfaceID, &p.Name, &p.PublicKey, &p.PrivateKey, &p.PresharedKey,
		&p.AllowedIPs, &p.ClientAllowedIPs, &p.IPv4Address, &p.IPv6Address, &p.Endpoint, &p.Dns,
		&p.Keepalive, &p.MTU,
		&p.Jc, &p.Jmin, &p.Jmax, &p.I1, &p.I2, &p.I3, &p.I4, &p.I5, &p.Cpad,
		&p.RekeyAfterTime, &p.RekeyTimeout, &p.RejectAfterTime, &p.KeepaliveTimeout, &p.MaxHsAttempts, &p.KeepaliveRange,
		&p.SpeedMbps,
		&p.Enabled, &p.ExpiresAt, &p.QuotaBytes, &p.Notes,
		&p.RxTotal, &p.TxTotal, &p.LastRxRaw, &p.LastTxRaw, &p.LiveRx, &p.LiveTx,
		&p.SpeedRx, &p.SpeedTx, &p.LastHandshake, &p.CreatedAt, &p.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("not found")

// ListPeers returns all peers of an interface ordered by tunnel IPv4 —
// NUMERICALLY (10.7.0.2 before 10.7.0.10). The SQL column is text, so the
// previous plain `ORDER BY ipv4_address` compared strings and got the
// numeric order wrong. Unparsable addresses keep string order at the end.
func (s *Store) ListPeers(ifaceID int64) ([]Peer, error) {
	rows, err := s.DB.Query(`SELECT `+peerCols+` FROM peers WHERE interface_id = ? ORDER BY ipv4_address`, ifaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Peer
	for rows.Next() {
		p, err := scanPeer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sortPeersByTunnelIP(out)
	return out, nil
}

// ipv4Key parses the host part of a tunnel address (with or without /prefix)
// into a comparable 32-bit number.
func ipv4Key(s string) (uint32, bool) {
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	ip := net.ParseIP(strings.TrimSpace(s))
	v4 := ip.To4()
	if v4 == nil {
		return 0, false
	}
	return uint32(v4[0])<<24 | uint32(v4[1])<<16 | uint32(v4[2])<<8 | uint32(v4[3]), true
}

func sortPeersByTunnelIP(peers []Peer) {
	slices.SortStableFunc(peers, func(a, b Peer) int {
		ka, oka := ipv4Key(a.IPv4Address)
		kb, okb := ipv4Key(b.IPv4Address)
		if oka && okb {
			if ka != kb {
				return cmp.Compare(ka, kb)
			}
			return strings.Compare(a.Name, b.Name)
		}
		if c := strings.Compare(a.IPv4Address, b.IPv4Address); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
}

// GetPeer loads one peer by id.
func (s *Store) GetPeer(id int64) (*Peer, error) {
	p, err := scanPeer(s.DB.QueryRow(`SELECT `+peerCols+` FROM peers WHERE id = ?`, id))
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	return p, err
}

// GetPeerByPub loads one peer by public key.
func (s *Store) GetPeerByPub(pub string) (*Peer, error) {
	p, err := scanPeer(s.DB.QueryRow(`SELECT `+peerCols+` FROM peers WHERE public_key = ?`, pub))
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	return p, err
}

// CountPeers returns the number of peers of an interface.
func (s *Store) CountPeers(ifaceID int64) (int64, error) {
	var n int64
	err := s.DB.QueryRow(`SELECT COUNT(*) FROM peers WHERE interface_id = ?`, ifaceID).Scan(&n)
	return n, err
}

// CreatePeer inserts a peer and returns its id.
func (s *Store) CreatePeer(p *Peer) (int64, error) {
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	if p.CreatedAt == "" {
		p.CreatedAt = now
	}
	createdAt := p.CreatedAt
	res, err := s.DB.Exec(`INSERT INTO peers
                (interface_id, name, public_key, private_key, preshared_key,
                 allowed_ips, client_allowed_ips, ipv4_address, ipv6_address, endpoint, dns, keepalive, mtu,
                 jc, jmin, jmax, i1, i2, i3, i4, i5, cpad,
                 rekey_after_time, rekey_timeout, reject_after_time, keepalive_timeout, max_hs_attempts, keepalive_range,
                 speed_mbps,
                 enabled, expires_at, quota_bytes, notes,
                 rx_total, tx_total, last_rx_raw, last_tx_raw, live_rx, live_tx, speed_rx, speed_tx, last_handshake,
                 created_at, updated_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		p.InterfaceID, p.Name, p.PublicKey, p.PrivateKey, p.PresharedKey,
		p.AllowedIPs, p.ClientAllowedIPs, p.IPv4Address, p.IPv6Address, p.Endpoint, p.Dns,
		p.Keepalive, p.MTU,
		p.Jc, p.Jmin, p.Jmax, p.I1, p.I2, p.I3, p.I4, p.I5, p.Cpad,
		p.RekeyAfterTime, p.RekeyTimeout, p.RejectAfterTime, p.KeepaliveTimeout, p.MaxHsAttempts, p.KeepaliveRange,
		p.SpeedMbps,
		p.Enabled, p.ExpiresAt, p.QuotaBytes, p.Notes,
		p.RxTotal, p.TxTotal, p.LastRxRaw, p.LastTxRaw, p.LiveRx, p.LiveTx,
		p.SpeedRx, p.SpeedTx, p.LastHandshake,
		createdAt, now)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdatePeerEditable persists all admin-editable peer fields.
func (s *Store) UpdatePeerEditable(p *Peer) error {
	_, err := s.DB.Exec(`UPDATE peers SET
                name=?, ipv4_address=?, ipv6_address=?, allowed_ips=?, client_allowed_ips=?, endpoint=?, dns=?, keepalive=?, mtu=?,
                jc=?, jmin=?, jmax=?, i1=?, i2=?, i3=?, i4=?, i5=?, cpad=?,
                rekey_after_time=?, rekey_timeout=?, reject_after_time=?, keepalive_timeout=?, max_hs_attempts=?, keepalive_range=?,
                speed_mbps=?,
                expires_at=?, quota_bytes=?, notes=?,
                updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
                WHERE id=?`,
		p.Name, p.IPv4Address, p.IPv6Address, p.AllowedIPs, p.ClientAllowedIPs, p.Endpoint, p.Dns, p.Keepalive, p.MTU,
		p.Jc, p.Jmin, p.Jmax, p.I1, p.I2, p.I3, p.I4, p.I5, p.Cpad,
		p.RekeyAfterTime, p.RekeyTimeout, p.RejectAfterTime, p.KeepaliveTimeout, p.MaxHsAttempts, p.KeepaliveRange,
		p.SpeedMbps,
		p.ExpiresAt, p.QuotaBytes, p.Notes, p.ID)
	return err
}

// SetPeerPresharedKey stores or clears a peer's pre-shared key (""
// removes it). The kernel state is applied separately via syncconf.
func (s *Store) SetPeerPresharedKey(id int64, psk string) error {
	_, err := s.DB.Exec(`UPDATE peers SET preshared_key=?, updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=?`, psk, id)
	return err
}

// SetPeerEnabled toggles a peer (kernel state is applied separately).
func (s *Store) SetPeerEnabled(id int64, enabled bool) error {
	v := 0
	if enabled {
		v = 1
	}
	_, err := s.DB.Exec(`UPDATE peers SET enabled=?, updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=?`, v, id)
	return err
}

// DeletePeer removes a peer row and its daily traffic (admin action only).
func (s *Store) DeletePeer(id int64) error {
	_, err := s.DB.Exec(`DELETE FROM peers WHERE id = ?`, id)
	return err
}

// ResetPeerStats zeroes all traffic counters (admin action only).
func (s *Store) ResetPeerStats(id int64) error {
	_, err := s.DB.Exec(`UPDATE peers SET
                rx_total=0, tx_total=0, last_rx_raw=-1, last_tx_raw=-1,
                live_rx=0, live_tx=0, speed_rx=0, speed_tx=0, last_handshake=0,
                updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=?`, id)
	if err != nil {
		return err
	}
	_, err = s.DB.Exec(`DELETE FROM traffic_daily WHERE peer_id = ?`, id)
	return err
}

// NextFreeIPv4 allocates the lowest free host address inside the interface pool.
// The first host address of the pool belongs to the server interface itself.
func (s *Store) NextFreeIPv4(ifaceID int64, cidr, serverAddr string) (string, error) {
	_, ipn, err := net.ParseCIDR(cidr)
	if err != nil {
		return "", fmt.Errorf("invalid pool cidr %q: %w", cidr, err)
	}
	used, err := s.usedIPv4s(ifaceID)
	if err != nil {
		return "", err
	}
	base := ipn.IP.To4()
	if base == nil {
		return "", fmt.Errorf("pool cidr %q is not IPv4", cidr)
	}
	serverIP := ""
	if serverAddr != "" {
		if sip, _, err := net.ParseCIDR(serverAddr); err == nil {
			serverIP = sip.String()
		}
	}
	cur := append([]byte{}, base...)
	ones, bits := ipn.Mask.Size()
	size := uint64(1) << uint(bits-ones)
	// cap the scan so huge prefixes cannot stall the request
	maxTry := size
	if maxTry > 65536 {
		maxTry = 65536
	}
	for i := uint64(1); i < maxTry && i < size-1; i++ {
		incIP(cur)
		c := net.IP(append([]byte{}, cur...)).String()
		if i == size-1 && bits-ones >= 24 {
			continue // broadcast for typical subnets
		}
		if c == serverIP {
			continue
		}
		if !used[c] {
			return c + "/32", nil
		}
	}
	return "", fmt.Errorf("no free IPv4 address in pool %s", cidr)
}

func (s *Store) usedIPv4s(ifaceID int64) (map[string]bool, error) {
	rows, err := s.DB.Query(`SELECT ipv4_address FROM peers WHERE interface_id = ? AND ipv4_address != ''`, ifaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, err
		}
		if ip, _, err := net.ParseCIDR(a); err == nil {
			out[ip.String()] = true
		} else {
			out[a] = true
		}
	}
	return out, rows.Err()
}

func incIP(b []byte) {
	for i := len(b) - 1; i >= 0; i-- {
		b[i]++
		if b[i] != 0 {
			return
		}
	}
}
