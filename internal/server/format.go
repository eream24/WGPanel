package server

import (
	"fmt"
	"strings"
	"time"
)

// formatBytes renders a byte count in human-readable decimal units.
func formatBytes(n int64) string {
	if n < 0 {
		return "?"
	}
	const unit = 1024.0
	f := float64(n)
	if f < unit {
		return fmt.Sprintf("%d B", n)
	}
	units := []string{"KB", "MB", "GB", "TB", "PB"}
	i := -1
	for f >= unit && i < len(units)-1 {
		f /= unit
		i++
	}
	if f >= 100 {
		return fmt.Sprintf("%.0f %s", f, units[i])
	}
	return fmt.Sprintf("%.1f %s", f, units[i])
}

// formatSpeed renders bytes/sec.
func formatSpeed(n int64) string {
	if n <= 0 {
		return "0 B/s"
	}
	return formatBytes(n) + "/s"
}

// formatDate normalizes RFC3339 or date-only strings to YYYY-MM-DD.
func formatDate(s string) string {
	for _, l := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.000Z", "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.Parse(l, s); err == nil {
			return t.Format("2006-01-02")
		}
	}
	return s
}

// formatDateTime renders a timestamp string as local-looking YYYY-MM-DD HH:MM.
func formatDateTime(s string) string {
	for _, l := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.000Z"} {
		if t, err := time.Parse(l, s); err == nil {
			return t.Format("2006-01-02 15:04")
		}
	}
	return s
}

// trimPort strips the port from host:port.
func trimPort(s string) string {
	if h, _, err := splitHostPort(s); err == nil {
		return h
	}
	return s
}

func splitHostPort(s string) (string, string, error) {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return s, "", nil
	}
	return s[:i], s[i+1:], nil
}

// divf divides two int64s as floats (used by templates).
func divf(a, b int64) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) / float64(b)
}
