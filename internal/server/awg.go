package server

import (
        "fmt"
        "strconv"
        "strings"

        "wgpanel/internal/store"
)

// ---- AmneziaWG obfuscation parameter validation ----
//
// Sources for the constraints:
//   - AmneziaWG documentation: Jc 0–128 (recommended 4–12), Jmin/Jmax 0–1280
//     with Jmin < Jmax, S1/S2 15–150, H1–H4 must NOT overlap, single value or
//     "lo-hi" range, values 5..2147483647.
//   - awg-tools config parser (u32_range_from_string): H values are decimal,
//     a single u32 or "lo-hi" with lo <= hi <= 4294967295.
//   - Packet-size rule: an AWG handshake INITIATION is 148 bytes + S1 junk, a
//     RESPONSE is 92 bytes + S2 junk. If S2 == S1 + 56 both packets share one
//     total size and a DPI box can match both message types with a single
//     length rule — therefore S2 must never equal S1 + 56.
//
// Everything is validated ON SAVE so a broken value can never reach the
// generated wg0.conf or any client config (awg-quick would refuse the whole
// interface at bring-up and the error would be far less obvious).

const (
        awgJcMax          = 128
        awgJunkSizeMax    = 1280
        awgSMin           = 15
        awgSMax           = 150
        awgHeaderMax      = 4294967295 // u32 bound accepted by awg-tools
        awgHeaderGenMax   = 2147483647 // documented maximum (generation)
        awgHeaderGenMin   = 5          // documented minimum (generation)
        awgInitOverhead   = 148        // AWG handshake initiation size before junk
        awgRespOverhead   = 92         // AWG handshake response size before junk
        awgIValsMaxLength = 160
)

func awgJunkErr(kind, name string, v, lo, hi int) string {
        return fmt.Sprintf("%s %s must be %d–%d (got %d)", kind, name, lo, hi, v)
}

// awgHeaderRange parses one H value in awg-tools format: "1234" or "lo-hi".
// Empty means "not set" and is handled by the callers.
func awgHeaderRange(s string) (lo, hi int64, err error) {
        s = strings.TrimSpace(s)
        loStr, hiStr, isRange := strings.Cut(s, "-")
        if !isRange {
                loStr, hiStr = s, s
        }
        v1, e1 := strconv.ParseInt(strings.TrimSpace(loStr), 10, 64)
        v2, e2 := strconv.ParseInt(strings.TrimSpace(hiStr), 10, 64)
        if e1 != nil || e2 != nil {
                return 0, 0, fmt.Errorf("must be a number or a range like 1234-5678 (got %q)", s)
        }
        if v1 > awgHeaderMax || v2 > awgHeaderMax || v1 < 0 || v2 < 0 {
                return 0, 0, fmt.Errorf("is outside 0–%d (got %q)", awgHeaderMax, s)
        }
        if isRange && v2 < v1 {
                return 0, 0, fmt.Errorf("range start must not exceed the end (got %q)", s)
        }
        return v1, v2, nil
}

// awgHeaderOverlap reports whether two header ranges intersect. Two peers of
// H1..H4 sharing one value (or one range value inside another) would let one
// DPI rule match two different message types — the docs require no overlap.
func awgHeaderOverlap(aLo, aHi, bLo, bHi int64) bool {
        return aLo <= bHi && bLo <= aHi
}

// checkAWGJunk validates the client-controllable junk trio (Jc/Jmin/Jmax).
// zero = unset. errors describe the FIRST problem only.
func checkAWGJunk(jc, jmin, jmax int) string {
        if jc < 0 || jc > awgJcMax {
                return awgJunkErr("Jc", "", jc, 0, awgJcMax)
        }
        if jmin < 0 || jmin > awgJunkSizeMax {
                return awgJunkErr("Jmin", "", jmin, 0, awgJunkSizeMax)
        }
        if jmax < 0 || jmax > awgJunkSizeMax {
                return awgJunkErr("Jmax", "", jmax, 0, awgJunkSizeMax)
        }
        if jc > 0 && jmin >= jmax {
                return fmt.Sprintf("with junk enabled, Jmin (%d) must be less than Jmax (%d)", jmin, jmax)
        }
        return ""
}

// checkAWGHeaders validates H1..H4: format, bounds and pairwise non-overlap.
// Empty = unset (the panel then writes no H line and awg falls back to the
// stock WireGuard headers).
func checkAWGHeaders(h [4]string) string {
        type span struct {
                lo, hi int64
        }
        var set []span
        names := []string{"H1", "H2", "H3", "H4"}
        for i, v := range h {
                if strings.TrimSpace(v) == "" {
                        continue
                }
                lo, hi, err := awgHeaderRange(v)
                if err != nil {
                        return names[i] + " " + err.Error()
                }
                for j, prev := range set {
                        if awgHeaderOverlap(lo, hi, prev.lo, prev.hi) {
                                return fmt.Sprintf("%s (%q) overlaps %s — the four header values/ranges must not overlap", names[i], v, names[j])
                        }
                }
                set = append(set, span{lo, hi})
        }
        return ""
}

// checkAWGIVals validates I1..I5. awg-tools stores them as opaque strings,
// but they end up verbatim in config files: keep them short and to a safe
// charset (hex digits, separators) with no spaces.
func checkAWGIVals(vals ...string) string {
        for _, v := range vals {
                if v == "" {
                        continue
                }
                if len(v) > awgIValsMaxLength {
                        return fmt.Sprintf("I-values must be at most %d characters (got %d)", awgIValsMaxLength, len(v))
                }
                for _, r := range v {
                        ok := r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F' ||
                                r == ',' || r == ';' || r == ':' || r == '.' || r == '-'
                        if !ok {
                                return fmt.Sprintf("I-values accept hex digits and , ; : . - only (got %q)", v)
                        }
                }
        }
        return ""
}

// checkAWGSizes validates the interface-level S1..S4 paddings.
func checkAWGSizes(s1, s2, s3, s4 int) string {
        for _, e := range []struct {
                name string
                v    int
        }{{"S1", s1}, {"S2", s2}, {"S3", s3}} {
                if e.v != 0 && (e.v < awgSMin || e.v > awgSMax) {
                        return awgJunkErr("padding", e.name, e.v, awgSMin, awgSMax)
                }
        }
        if s4 < 0 || s4 > 65535 {
                return awgJunkErr("padding", "S4", s4, 0, 65535)
        }
        // 148 + S1 must never equal 92 + S2: otherwise initiation and response
        // packets share one total size and are trivially confusable for DPI.
        if s1 > 0 && s2 > 0 && s1+awgInitOverhead-awgRespOverhead == s2 {
                return fmt.Sprintf("S2 (%d) must not equal S1 + 56 (%d) — both handshake packets would share the same total size", s2, s1+56)
        }
        return ""
}

// validateAWGInterface checks the whole interface AWG block. It returns the
// list of problems (empty = valid).
func validateAWGInterface(ifc *store.Interface) []string {
        if ifc.IsAWG != 1 {
                return nil
        }
        var errs []string
        if msg := checkAWGJunk(ifc.Jc, ifc.Jmin, ifc.Jmax); msg != "" {
                errs = append(errs, msg)
        }
        if msg := checkAWGSizes(ifc.S1, ifc.S2, ifc.S3, ifc.S4); msg != "" {
                errs = append(errs, msg)
        }
        if msg := checkAWGHeaders([4]string{ifc.H1, ifc.H2, ifc.H3, ifc.H4}); msg != "" {
                errs = append(errs, msg)
        }
        if msg := checkAWGIVals(ifc.I1, ifc.I2, ifc.I3, ifc.I4, ifc.I5); msg != "" {
                errs = append(errs, msg)
        }
        return errs
}

// validateAWGClientOverride checks a per-client Jc/Jmin/Jmax override against
// its own bounds AND against the effective values (override or interface
// default) the client config will actually contain.
func validateAWGClientOverride(ifc *store.Interface, jc, jmin, jmax int, iVals ...string) []string {
        if ifc.IsAWG != 1 {
                return nil
        }
        var errs []string
        for _, e := range []struct {
                name string
                v    int
        }{{"Jc", jc}, {"Jmin", jmin}, {"Jmax", jmax}} {
                if e.v < 0 {
                        errs = append(errs, awgJunkErr("override", e.name, e.v, 0, 1280))
                }
        }
        if len(errs) == 0 {
                if msg := checkAWGJunk(pickInt(jc, ifc.Jc), pickInt(jmin, ifc.Jmin), pickInt(jmax, ifc.Jmax)); msg != "" {
                        errs = append(errs, "effective "+msg)
                }
        }
        if msg := checkAWGIVals(iVals...); msg != "" {
                errs = append(errs, msg)
        }
        return errs
}

// awgErrorsToFlash joins validation problems for the flash message.
func awgErrorsToFlash(errs []string) string {
        return strings.Join(errs, "; ")
}
