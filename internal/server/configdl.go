package server

import (
	"fmt"
	"mime"
	"net/http"
	"strings"

	qrcode "github.com/skip2/go-qrcode"
)

// sanitizeFilename makes a peer name safe as a download filename.
func sanitizeFilename(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	out := strings.Trim(b.String(), "-.")
	if out == "" {
		out = "config"
	}
	return out
}

// isPlainASCIIName reports whether s is safe to put verbatim inside a quoted
// Content-Disposition parameter (printable ASCII, no quote/backslash games).
func isPlainASCIIName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7E || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// rfc5987 encodes s as the ext-value of a filename* parameter: only RFC 3986
// unreserved characters survive verbatim, everything else (every non-ASCII
// byte, quotes, spaces) is percent-encoded.
func rfc5987(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// contentDisposition builds the Content-Disposition header for a peer config
// download. Non-ASCII names (e.g. Persian user names) travel in the RFC 5987
// filename* parameter so the browser saves the file as the REAL user name
// (علی.conf), while simple clients that only read `filename=` get the
// ASCII-safe sanitized fallback instead of a bare "config.conf".
func contentDisposition(name string) string {
	raw := name + ".conf"
	if isPlainASCIIName(raw) {
		return fmt.Sprintf("attachment; filename=%q", raw)
	}
	fallback := sanitizeFilename(name) + ".conf"
	return fmt.Sprintf("attachment; filename=%q; filename*=UTF-8''%s", fallback, rfc5987(raw))
}

// handlePeerConfig downloads the client config as a file.
func (s *Server) handlePeerConfig(w http.ResponseWriter, r *http.Request) {
	p, ifc, status, err := s.loadPeer(r)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	conf := s.ClientConfig(ifc, p, r.Host)
	w.Header().Set("Content-Type", mime.TypeByExtension(".conf"))
	w.Header().Set("Content-Disposition", contentDisposition(p.Name))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(conf))
}

// handlePeerQR renders the client config as a scannable QR code PNG.
func (s *Server) handlePeerQR(w http.ResponseWriter, r *http.Request) {
	p, ifc, status, err := s.loadPeer(r)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	conf := s.ClientConfig(ifc, p, r.Host)
	png, err := qrcode.New(conf, qrcode.Medium)
	if err != nil {
		// AmneziaWG configs with long I1..I5 strings can exceed Medium capacity
		png, err = qrcode.New(conf, qrcode.Low)
	}
	if err != nil {
		http.Error(w, "this config is too large for a QR code - download the .conf file instead", http.StatusUnprocessableEntity)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	data, err := png.PNG(512)
	if err != nil {
		return
	}
	_, _ = w.Write(data)
}
