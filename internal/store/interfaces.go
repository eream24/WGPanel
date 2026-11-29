package store

import (
	"database/sql"
	"time"
)

// Interface mirrors the interfaces table.
type Interface struct {
	ID                             int64
	Name                           string
	Device                         string
	ListenPort                     int
	PrivateKey                     string
	PublicKey                      string
	Address                        string
	AddressV6                      string
	IPv4CIDR                       string
	MTU                            int
	IsAWG                          int
	Jc, Jmin, Jmax, S1, S2, S3, S4 int
	H1, H2, H3, H4                 string
	I1, I2, I3, I4, I5             string
	// AmneziaWG 3.x ("third line") parameters. Written into the device
	// conf only when the awg toolchain understands them (major version 3).
	Hpk                              string // HeaderProtectionKey: 32-byte base64 (awg genkey output)
	Cpad                             string // ContentPaddingAddition: number or "lo-hi" range
	RekeyAfterTime                   string
	RekeyTimeout                     string
	RejectAfterTime                  string
	KeepaliveTimeout                 string
	MaxHsAttempts                    string // MaxHandshakeAttempts
	RandTrailers                     int    // RandomTrailers: two-sided, every client needs 3.1+
	NoCookies                        int    // DisableCookies: one-sided (server only)
	PreUp, PostUp, PreDown, PostDown string
	Enabled                          int
	CreatedAt                        string
	UpdatedAt                        string
}

const ifaceCols = `id, name, device, listen_port, private_key, public_key, address, address_v6,
        ipv4_cidr, mtu, is_awg, jc, jmin, jmax, s1, s2, s3, s4,
        h1, h2, h3, h4, i1, i2, i3, i4, i5,
        hpk, cpad, rekey_after_time, rekey_timeout, reject_after_time, keepalive_timeout, max_hs_attempts, rand_trailers, no_cookies,
        pre_up, post_up, pre_down, post_down, enabled, created_at, updated_at`

func scanInterface(row interface{ Scan(...any) error }) (*Interface, error) {
	var i Interface
	err := row.Scan(&i.ID, &i.Name, &i.Device, &i.ListenPort, &i.PrivateKey, &i.PublicKey,
		&i.Address, &i.AddressV6, &i.IPv4CIDR, &i.MTU, &i.IsAWG,
		&i.Jc, &i.Jmin, &i.Jmax, &i.S1, &i.S2, &i.S3, &i.S4,
		&i.H1, &i.H2, &i.H3, &i.H4, &i.I1, &i.I2, &i.I3, &i.I4, &i.I5,
		&i.Hpk, &i.Cpad, &i.RekeyAfterTime, &i.RekeyTimeout, &i.RejectAfterTime,
		&i.KeepaliveTimeout, &i.MaxHsAttempts, &i.RandTrailers, &i.NoCookies,
		&i.PreUp, &i.PostUp, &i.PreDown, &i.PostDown, &i.Enabled, &i.CreatedAt, &i.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &i, nil
}

// ListInterfaces returns all interfaces ordered by id.
func (s *Store) ListInterfaces() ([]Interface, error) {
	rows, err := s.DB.Query(`SELECT ` + ifaceCols + ` FROM interfaces ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Interface
	for rows.Next() {
		i, err := scanInterface(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *i)
	}
	return out, rows.Err()
}

// GetInterface loads one interface by id.
func (s *Store) GetInterface(id int64) (*Interface, error) {
	i, err := scanInterface(s.DB.QueryRow(`SELECT `+ifaceCols+` FROM interfaces WHERE id = ?`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return i, err
}

// CountInterfaces returns the number of interfaces.
func (s *Store) CountInterfaces() (int64, error) {
	var n int64
	err := s.DB.QueryRow(`SELECT COUNT(*) FROM interfaces`).Scan(&n)
	return n, err
}

// CreateInterface inserts a new interface row.
func (s *Store) CreateInterface(i *Interface) (int64, error) {
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	res, err := s.DB.Exec(`INSERT INTO interfaces
                (name, device, listen_port, private_key, public_key, address, address_v6, ipv4_cidr,
                 mtu, is_awg, jc, jmin, jmax, s1, s2, s3, s4,
                 h1, h2, h3, h4, i1, i2, i3, i4, i5,
                 hpk, cpad, rekey_after_time, rekey_timeout, reject_after_time, keepalive_timeout, max_hs_attempts, rand_trailers, no_cookies,
                 pre_up, post_up, pre_down, post_down, enabled, created_at, updated_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		i.Name, i.Device, i.ListenPort, i.PrivateKey, i.PublicKey, i.Address, i.AddressV6, i.IPv4CIDR,
		i.MTU, i.IsAWG, i.Jc, i.Jmin, i.Jmax, i.S1, i.S2, i.S3, i.S4,
		i.H1, i.H2, i.H3, i.H4, i.I1, i.I2, i.I3, i.I4, i.I5,
		i.Hpk, i.Cpad, i.RekeyAfterTime, i.RekeyTimeout, i.RejectAfterTime,
		i.KeepaliveTimeout, i.MaxHsAttempts, i.RandTrailers, i.NoCookies,
		i.PreUp, i.PostUp, i.PreDown, i.PostDown, i.Enabled, now, now)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateInterface persists mutable interface fields.
func (s *Store) UpdateInterface(i *Interface) error {
	_, err := s.DB.Exec(`UPDATE interfaces SET
                name=?, device=?, listen_port=?, private_key=?, public_key=?, address=?, address_v6=?, ipv4_cidr=?,
                mtu=?, is_awg=?, jc=?, jmin=?, jmax=?, s1=?, s2=?, s3=?, s4=?,
                h1=?, h2=?, h3=?, h4=?, i1=?, i2=?, i3=?, i4=?, i5=?,
                hpk=?, cpad=?, rekey_after_time=?, rekey_timeout=?, reject_after_time=?, keepalive_timeout=?, max_hs_attempts=?, rand_trailers=?, no_cookies=?,
                pre_up=?, post_up=?, pre_down=?, post_down=?, enabled=?,
                updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
                WHERE id=?`,
		i.Name, i.Device, i.ListenPort, i.PrivateKey, i.PublicKey, i.Address, i.AddressV6, i.IPv4CIDR,
		i.MTU, i.IsAWG, i.Jc, i.Jmin, i.Jmax, i.S1, i.S2, i.S3, i.S4,
		i.H1, i.H2, i.H3, i.H4, i.I1, i.I2, i.I3, i.I4, i.I5,
		i.Hpk, i.Cpad, i.RekeyAfterTime, i.RekeyTimeout, i.RejectAfterTime,
		i.KeepaliveTimeout, i.MaxHsAttempts, i.RandTrailers, i.NoCookies,
		i.PreUp, i.PostUp, i.PreDown, i.PostDown, i.Enabled, i.ID)
	return err
}

// DeleteInterface removes an interface and (via cascade) its peers/traffic.
func (s *Store) DeleteInterface(id int64) error {
	_, err := s.DB.Exec(`DELETE FROM interfaces WHERE id = ?`, id)
	return err
}
