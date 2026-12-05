package server

import (
        "html/template"
        "strings"

        "wgpanel/internal/store"
)

// dailySVG renders an inline SVG bar chart for the given day points.
// Direction semantics: the SERVER's tx counter is the user's DOWNLOAD
// and the server's rx counter is the user's UPLOAD — labels follow that.
// No external JS libraries are used, so the page loads
// instantly even on an air-gapped network.
func dailySVG(pts []store.DayPoint, w, h int) template.HTML {
        if len(pts) == 0 {
                return template.HTML(`<div class="chart-empty">No traffic data yet.</div>`)
        }
        const (
                ml = 52
                mr = 10
                // 26px top margin: the down/up legend (y=2..12) used to sit ON the
                // top gridline (mt was 10) and collided with its "4.5 TB" label.
                mt = 26
                mb = 22
        )
        plotW := float64(w - ml - mr)
        plotH := float64(h - mt - mb)

        var maxV float64
        for _, p := range pts {
                t := float64(p.Rx + p.Tx)
                if t > maxV {
                        maxV = t
                }
        }
        maxV = niceMax(maxV)

        n := len(pts)
        slot := plotW / float64(n)
        barW := slot * 0.72
        if barW > 26 {
                barW = 26
        }

        var b strings.Builder
        b.WriteString(`<svg class="chart" viewBox="0 0 ` + itoa(w) + ` ` + itoa(h) + `" role="img" aria-label="daily traffic chart">`)

        // horizontal grid
        labels := 4
        for i := 0; i <= labels; i++ {
                frac := float64(i) / float64(labels)
                y := mt + plotH*(1-frac)
                b.WriteString(`<line class="grid" x1="` + itoa(ml) + `" y1="` + ftoa(y) + `" x2="` + itoa(w-mr) + `" y2="` + ftoa(y) + `"/>`)
                lab := formatBytes(int64(maxV * frac))
                b.WriteString(`<text class="axis" x="` + itoa(ml-6) + `" y="` + ftoa(y+3.5) + `" text-anchor="end">` + lab + `</text>`)
        }

        step := (n + 5) / 6
        for i, p := range pts {
                total := float64(p.Rx + p.Tx)
                hTotal := total / maxV * plotH
                hTx := float64(p.Tx) / maxV * plotH
                hRx := hTotal - hTx
                x := float64(ml) + slot*float64(i) + (slot-barW)/2
                baseY := mt + plotH
                if hTx > 0 {
                        b.WriteString(`<rect class="bar-tx" x="` + ftoa(x) + `" y="` + ftoa(baseY-hTx) + `" width="` + ftoa(barW) + `" height="` + ftoa(hTx) + `"><title>` + p.Day + ` — down: ` + formatBytes(p.Tx) + ` · up: ` + formatBytes(p.Rx) + `</title></rect>`)
                }
                if hRx > 0 {
                        b.WriteString(`<rect class="bar-rx" x="` + ftoa(x) + `" y="` + ftoa(baseY-hTx-hRx) + `" width="` + ftoa(barW) + `" height="` + ftoa(hRx) + `"><title>` + p.Day + ` — down: ` + formatBytes(p.Tx) + ` · up: ` + formatBytes(p.Rx) + `</title></rect>`)
                }
                if i%step == 0 {
                        b.WriteString(`<text class="axis" x="` + ftoa(x+barW/2) + `" y="` + itoa(h-6) + `" text-anchor="middle">` + p.Day[5:] + `</text>`)
                }
        }

        // legend (server tx = user download, server rx = user upload)
        b.WriteString(`<rect class="bar-tx" x="` + itoa(ml) + `" y="2" width="10" height="10" rx="2"/><text class="axis legend" x="` + itoa(ml+14) + `" y="11">down</text>`)
        b.WriteString(`<rect class="bar-rx" x="` + itoa(ml+64) + `" y="2" width="10" height="10" rx="2"/><text class="axis legend" x="` + itoa(ml+78) + `" y="11">up</text>`)
        b.WriteString(`</svg>`)
        return template.HTML(b.String())
}

func niceMax(v float64) float64 {
        if v <= 0 {
                return 1
        }
        exp := 1.0
        for v >= 10 {
                v /= 10
                exp *= 10
        }
        for v < 1 {
                v *= 10
                exp /= 10
        }
        // v in [1,10)
        switch {
        case v <= 1:
                v = 1
        case v <= 2:
                v = 2
        case v <= 5:
                v = 5
        default:
                v = 10
        }
        return v * exp
}

func itoa(n int) string { return strconvItoa(n) }

// ftoa renders a coordinate with up to two fractional digits, always safe:
// the previous version sliced s[:len(s)-2] which PANICKED (slice bounds out
// of range) for any value below 0.095 — i.e. a bar of a few MB next to a
// multi-GB monthly max made the whole dashboard return an HTTP 500. Values
// are non-negative SVG coordinates; negatives clamp to zero.
func ftoa(f float64) string {
        n := int(f*100 + 0.5)
        if n < 0 {
                n = 0
        }
        whole := n / 100
        frac := n % 100
        if frac == 0 {
                return strconvItoa(whole)
        }
        return strconvItoa(whole) + "." + twoDigits(frac)
}

func twoDigits(n int) string {
        return string([]byte{byte('0' + n/10), byte('0' + n%10)})
}

func strconvItoa(n int) string {
        if n == 0 {
                return "0"
        }
        neg := n < 0
        if neg {
                n = -n
        }
        var b [24]byte
        i := len(b)
        for n > 0 {
                i--
                b[i] = byte('0' + n%10)
                n /= 10
        }
        if neg {
                i--
                b[i] = '-'
        }
        return string(b[i:])
}
