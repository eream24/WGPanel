package server

import (
        "regexp"
        "strings"
        "testing"
        "time"

        "wgpanel/internal/store"
)

// TestFtoaSafe pins the ftoa regression: the old implementation sliced
// s[:len(s)-2] and PANICKED for values below 0.095 — a fresh day with a few
// MB of traffic next to a multi-GB monthly max crashed every dashboard
// request (HTTP 500) until enough traffic accumulated.
func TestFtoaSafe(t *testing.T) {
        cases := map[float64]string{
                0:        "0",
                0.004:    "0", // below one hundredth -> rounds to 0
                0.044:    "0.04",
                0.094:    "0.09",
                0.095:    "0.10", // exactly one tenth
                8.714505: "8.71",
                26:       "26",
                60.913:   "60.91",
                171.5:    "171.50",
                168.0:    "168",
                -0.02:    "0", // negative coordinates clamp (never valid in the SVG)
        }
        for f, want := range cases {
                if got := ftoa(f); got != want {
                        t.Fatalf("ftoa(%v) = %q, want %q", f, got, want)
                }
        }
}

// TestDailySVGTinyBar renders a chart where one day carries a few MB while
// the max is multi-GB — the exact field condition that panicked before.
func TestDailySVGTinyBar(t *testing.T) {
        now := time.Now()
        pts := make([]store.DayPoint, 0, 14)
        for i := 13; i >= 0; i-- {
                day := now.AddDate(0, 0, -i).Format("2006-01-02")
                p := store.DayPoint{Day: day}
                if i == 0 {
                        p.Rx, p.Tx = 900*1024, 500*1024 // ~1.4 MB next to 3.3 GB
                } else if i == 13 {
                        p.Rx, p.Tx = 2600000000, 700000000
                }
                pts = append(pts, p)
        }
        defer func() {
                if r := recover(); r != nil {
                        t.Fatalf("dailySVG panicked: %v", r)
                }
        }()
        out := string(dailySVG(pts, 720, 190))
        if !strings.Contains(out, "</svg>") {
                t.Fatal("chart not rendered")
        }
        // the ~1.4 MB day must render as a sub-pixel-safe fraction, not a panic.
        // (A regex, not literal values: the exact two decimals depend on the
        // chart's top margin, which v1.4.0 moved from 10 to 26 to clear the
        // legend — the pinned "0.02"/"0.03" pair broke with that change.)
        re := regexp.MustCompile(`height="0\.0\d"`)
        if n := len(re.FindAllString(out, -1)); n < 2 {
                t.Fatalf("tiny bar heights missing from output (%d found): %s", n, out)
        }
}
