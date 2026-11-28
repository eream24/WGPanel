package store

import (
	"strconv"
)

// Settings is a simple typed key/value store.

func (s *Store) GetSetting(key, def string) (string, error) {
	var v string
	err := s.DB.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if err != nil {
		if err.Error() == "sql: no rows in result set" {
			return def, nil
		}
		return def, err
	}
	return v, nil
}

func (s *Store) SetSetting(key, value string) error {
	_, err := s.DB.Exec(`INSERT INTO settings(key, value) VALUES(?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

func (s *Store) GetIntSetting(key string, def int64) (int64, error) {
	v, err := s.GetSetting(key, "")
	if err != nil || v == "" {
		return def, err
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return def, nil
	}
	return n, nil
}

func (s *Store) SetIntSetting(key string, n int64) error {
	return s.SetSetting(key, strconv.FormatInt(n, 10))
}

// Frequently used settings keys.
const (
	KeyEndpointHost     = "endpoint_host" // host for client configs
	KeyClientDNS        = "client_default_dns"
	KeyClientMTU        = "client_default_mtu"
	KeyClientKeepalive  = "client_default_keepalive"
	KeyClientAllowedIPs = "client_default_allowed_ips"
	KeyOnlineThreshold  = "online_threshold_sec"
	KeyPollSeconds      = "poll_seconds"
	KeySessionHours     = "session_hours"
	KeyKeepDailyDays    = "keep_daily_days"
	KeyLastSyncError    = "last_sync_error"
	KeyLastSyncAt       = "last_sync_at"
)

// Hard caps for numeric settings. Without them a huge value overflows the
// arithmetic performed on top (hours*time.Hour for the session length,
// now.AddDate(0,0,-days) for pruning) and can make log-in impossible or
// prune the wrong window.
const (
	MaxSessionHours  int64 = 8760  // 1 year of login sessions is more than enough
	MaxKeepDailyDays int64 = 36500 // 100 years of daily stats
)
