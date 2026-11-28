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

// handlePeerConfig downloads the client config as a file.
func (s *Server) handlePeerConfig(w http.ResponseWriter, r *http.Request) {
	p, ifc, status, err := s.loadPeer(r)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	conf := s.ClientConfig(ifc, p, r.Host)
	w.Header().Set("Content-Type", mime.TypeByExtension(".conf"))
	w.Header().Set("Content-Disposition",
		fmt.Sprintf("attachment; filename=%q", sanitizeFilename(p.Name)+".conf"))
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
