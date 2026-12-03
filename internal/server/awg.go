package server

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"math/big"
	"regexp"
	"strconv"
	"strings"

	"wgpanel/internal/store"
)

// ---- AmneziaWG obfuscation parameter validation ----
//
// Constraint sources:
//   - AmneziaWG docs & the 3.1 installer reference (wiki.amnezia.host,
//     amneziawg-installer ADVANCED.en.md), amneziawg-go device/uapi.go.
//   - H values are decimal u32, single value or "lo-hi" range; ranges must
//     not overlap (u32_range_from_string).
//   - S sizes: the kernel reads the message type AT THE OFFSET given by S,
//     so S1-S4 must MATCH on server and clients; the doc bands (S1/S2
//     15-150, S3 8-55, S4 4-27 except 16) are RECOMMENDED, not enforced by
//     the kernel — an out-of-band value warns but saves (a hard error would
//     lock out admins whose imported configs already use such values).
//   - HeaderProtectionKey: 32-byte base64 (44 chars ending "=", the `awg
//     genkey` output). When set, S1-S4 must be >= 12 (the header-encryption
//     nonce is taken from the first 12 bytes of the S padding — the kernel
//     rejects smaller values). MUST match on both ends.
//   - ContentPaddingAddition and the five timers are ranges ("lo-hi" or a
//     bare number, u16 on the kernel); they do NOT need to match between
//     the sides. RandomTrailers is two-sided (enabling it server-only cuts
//     off every client), DisableCookies is one-sided.
//   - I1-I5 accept the AWG 2.0 packet-specification tag syntax
//     (<b 0xHEX>, <r N>, <rc N>, <rd N>, <t>) AND the legacy hex list form.
//
// The split between HARD errors (the kernel or the tools would reject them,
// or they break the handshake) and SOFT warnings (recommendations /
// fingerprint hygiene) means an admin can never be locked out of editing an
// imported interface that uses unusual values — they see a warning and the
// value still saves.

const (
	awgJcMax          = 128
	awgJunkSizeMax    = 65535 // u16 bound of the kernel's junk-size type
	awgJunkWarnMax    = 1280  // typical MTU: a larger junk packet can fragment
	awgSMin           = 15
	awgSMax           = 150
	awgHeaderMax      = 4294967295 // u32 bound accepted by awg-tools
	awgHeaderGenMax   = 2147483647 // documented maximum (generation)
	awgHeaderGenMin   = 5          // documented minimum (generation)
	awgInitOverhead   = 148        // AWG handshake initiation size before junk
	awgRespOverhead   = 92         // AWG handshake response size before junk
	awgRangeMax       = 65535      // u16 bound of the kernel's range type
	awgIValsMaxLength = 2048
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
// zero = unset. hard = the kernel/tools reject it or it is incoherent;
// soft = recommendation-level (fingerprint hygiene, mobile performance).
func checkAWGJunk(jc, jmin, jmax int) (hard, soft string) {
	if jc < 0 || jc > awgJcMax {
		return awgJunkErr("Jc", "", jc, 0, awgJcMax), ""
	}
	if jmin < 0 || jmin > awgJunkSizeMax {
		return awgJunkErr("Jmin", "", jmin, 0, awgJunkSizeMax), ""
	}
	if jmax < 0 || jmax > awgJunkSizeMax {
		return awgJunkErr("Jmax", "", jmax, 0, awgJunkSizeMax), ""
	}
	if jc > 0 && jmin >= jmax {
		return fmt.Sprintf("with junk enabled, Jmin (%d) must be less than Jmax (%d)", jmin, jmax), ""
	}
	var softs []string
	if jc > 0 && (jc < 3 || jc > 7) {
		softs = append(softs, "Jc outside the recommended 3–7 — larger values slow down the handshake noticeably on mobile networks")
	}
	if jmax > awgJunkWarnMax {
		softs = append(softs, fmt.Sprintf("Jmax (%d) is above a typical MTU (%d) — the junk packet can be fragmented, which looks suspicious to DPI; check the system MTU", jmax, awgJunkWarnMax))
	}
	return "", strings.Join(softs, "; ")
}

// checkAWGHeaders validates H1..H4: format, bounds and pairwise non-overlap.
// Empty = unset (the panel then writes no H line and awg falls back to the
// stock WireGuard headers). Overlapping headers break the handshake (the
// receiver cannot tell the message types apart), so they stay a HARD error.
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

// awgTagRe matches one AWG 2.0 packet-specification tag like <b 0x4142>, <r 16>, <rc 8>, <rd 4>, <t>.
var awgTagRe = regexp.MustCompile(`<[^<>]*>`)

// checkAWGIVals validates I1..I5. Both documented forms are accepted:
//   - AWG 2.0 tag syntax: "<b 0xc7000000><r 16><rc 8><rd 4><t>" (plus the
//     legacy/undocumented <c> and the kernel-only d/s/z/ds/dz tags)
//   - the legacy hex-list form of AWG 1.5: "c7000000,c7000000:;..-"
//
// HARD errors are values the toolchain cannot parse (odd hex length,
// malformed tags, sizes outside the u16 bound); SOFT warnings are values
// that parse but are discouraged (random junk above a typical MTU fragments
// the packet, size 0 adds nothing).
func checkAWGIVals(vals ...string) (hard, soft string) {
	var softs []string
	for _, v := range vals {
		if v == "" {
			continue
		}
		if len(v) > awgIValsMaxLength {
			return fmt.Sprintf("I-values must be at most %d characters (got %d)", awgIValsMaxLength, len(v)), ""
		}
		if strings.Count(v, "<") != strings.Count(v, ">") {
			return fmt.Sprintf("I-value %q has unbalanced < > tag brackets", v), ""
		}
		if strings.Count(v, "<") == 0 {
			// legacy form: hex digits and separators only
			for _, r := range v {
				ok := r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F' ||
					r == ',' || r == ';' || r == ':' || r == '.' || r == '-'
				if !ok {
					return fmt.Sprintf("I-values accept hex digits and , ; : . - only, or the AWG 2.0 tag syntax like <b 0x4142><r 16> (got %q)", v), ""
				}
			}
			continue
		}
		// tagged form: charset, balanced tags, well-formed tags. Everything
		// OUTSIDE tags must still be legacy hex/separator text.
		var outside strings.Builder
		last := 0
		for _, m := range awgTagRe.FindAllStringIndex(v, -1) {
			outside.WriteString(v[last:m[0]])
			last = m[1]
			inner := strings.TrimSpace(v[m[0]+1 : m[1]-1])
			if inner == "" {
				return fmt.Sprintf("I-value %q contains an empty <> tag", v), ""
			}
			ok, why, warn := awgTagCheck(inner)
			if !ok {
				return fmt.Sprintf("I-value %q contains a malformed tag <%s> — %s; expected forms like <b 0x4142>, <r 16>, <rc 8>, <rd 4> or <t>", v, inner, why), ""
			}
			if warn != "" {
				softs = append(softs, warn)
			}
		}
		outside.WriteString(v[last:])
		for _, r := range outside.String() {
			ok := r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F' ||
				r == ',' || r == ';' || r == ':' || r == '.' || r == '-'
			if !ok {
				return fmt.Sprintf("I-value %q has unexpected text %q outside of <...> tags", v, outside.String()), ""
			}
		}
	}
	return "", strings.Join(softs, "; ")
}

// awgTagCheck validates the inside of one <...> tag. ok=false means the
// toolchain cannot parse it (hard error); warn is a non-fatal recommendation.
func awgTagCheck(inner string) (ok bool, why, warn string) {
	fields := strings.Fields(inner)
	if len(fields) == 0 || len(fields) > 2 {
		return false, "empty or malformed tag", ""
	}
	cmd := fields[0]
	switch cmd {
	case "b", "r", "c", "t", "d", "s", "z", "rc", "rd", "ds", "dz":
	default:
		return false, "unknown tag command", ""
	}
	arg := ""
	if len(fields) == 2 {
		arg = fields[1]
	}
	hexArg := strings.TrimPrefix(strings.TrimPrefix(arg, "0x"), "0X")
	isHex := hexArg != ""
	if isHex {
		for _, r := range hexArg {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
				isHex = false
				break
			}
		}
	}
	switch cmd {
	case "b":
		// README: "[seq] is hex-encoded ... and is always even-sized".
		if !isHex {
			return false, "expected an even-sized hex byte sequence like <b 0x4142>", ""
		}
		if len(hexArg)%2 != 0 {
			return false, "the hex sequence must have an even number of digits (2 per byte)", ""
		}
	case "r", "rd", "rc":
		// README: random bytes/digits/chars of [size]; a size above the
		// system MTU fragments the packet (suspicious to DPI).
		if arg == "" {
			return false, "expected a size like <r 16>", ""
		}
		n, err := strconv.Atoi(arg)
		if err != nil {
			return false, "size must be a decimal number", ""
		}
		if n < 0 || n > awgRangeMax {
			return false, fmt.Sprintf("size must be 0–%d", awgRangeMax), ""
		}
		if n == 0 {
			warn = "random junk size 0 adds nothing"
		} else if n > awgJunkWarnMax {
			warn = fmt.Sprintf("random junk size %d is above a typical MTU (%d) and can fragment the handshake packet", n, awgJunkWarnMax)
		}
	case "t":
		if arg != "" {
			return false, "this tag takes no argument", ""
		}
	case "c":
		if arg != "" {
			return false, "this tag takes no argument", ""
		}
		// <c> appears in real wg-easy/AWG 2.0 configs but is absent from the
		// official 3.1 README — keep accepting it, just tell the admin.
		warn = "the <c> tag is not documented in the official AmneziaWG 3.1 README (accepted for compatibility — verify the client toolchain)"
	default:
		// d/s/z/ds/dz: optional numeric argument (kernel-only forms).
		if arg != "" && !isHex {
			return false, "invalid numeric argument", ""
		}
	}
	return true, "", warn
}

// checkAWGSizes validates the interface-level S1..S4 paddings. Hard = kernel
// bound; soft = the documented recommendation bands + the size-collision
// hygiene rules (they cannot stop the handshake, they only make the traffic
// statistically easier to fingerprint).
func checkAWGSizes(s1, s2, s3, s4 int) (hard, soft string) {
	for _, e := range []struct {
		name string
		v    int
	}{{"S1", s1}, {"S2", s2}, {"S3", s3}, {"S4", s4}} {
		if e.v < 0 || e.v > awgRangeMax {
			return awgJunkErr("padding", e.name, e.v, 0, awgRangeMax), ""
		}
	}
	for _, e := range []struct {
		name    string
		v       int
		lo, hi  int
		badVal  int
		badNote string
	}{{"S1", s1, awgSMin, awgSMax, 0, ""}, {"S2", s2, awgSMin, awgSMax, 0, ""},
		{"S3", s3, 8, 55, 0, ""}, {"S4", s4, 4, 27, 16, " (a data packet padding of 16 keeps a tell-tale multiple-of-16 length trait)"}} {
		if e.v == 0 {
			continue // unset
		}
		if e.v < e.lo || e.v > e.hi {
			soft = fmt.Sprintf("%s = %d is outside the recommended %d–%d band — it saves, but check the other side uses the same value (S1–S4 must MATCH or packets are dropped)", e.name, e.v, e.lo, e.hi)
			break
		}
		if e.badVal != 0 && e.v == e.badVal {
			soft = fmt.Sprintf("%s = 16 is discouraged%s", e.name, e.badNote)
			break
		}
	}
	// 148 + S1 must never equal 92 + S2: otherwise initiation and response
	// packets share one total size and are trivially confusable for DPI.
	if s1 > 0 && s2 > 0 && s1+awgInitOverhead-awgRespOverhead == s2 {
		soft = fmt.Sprintf("S2 (%d) equals S1 + 56 (%d) — both handshake packets then share the same total size; recommended to change", s2, s1+56)
	}
	if s2 > 0 && s3 > 0 && s3 == s2+28 {
		soft = fmt.Sprintf("S3 (%d) equals S2 + 28 — response and cookie packets then share one total size; recommended to change", s3)
	}
	return "", soft
}

// awgRangeValue validates a "lo-hi" range or bare number (u16 on the kernel,
// the format ContentPaddingAddition and the five 3.x timers use).
// An EMPTY value means "not set" and is valid everywhere.
func awgRangeValue(name, s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	loStr, hiStr, isRange := strings.Cut(s, "-")
	if !isRange {
		loStr, hiStr = s, s
	}
	v1, e1 := strconv.ParseInt(strings.TrimSpace(loStr), 10, 64)
	v2, e2 := strconv.ParseInt(strings.TrimSpace(hiStr), 10, 64)
	if e1 != nil || e2 != nil {
		return fmt.Sprintf("%s must be a number or a range like 32-128 (got %q)", name, s)
	}
	if v1 < 0 || v1 > awgRangeMax || v2 < 0 || v2 > awgRangeMax {
		return fmt.Sprintf("%s is outside 0–%d (got %q)", name, awgRangeMax, s)
	}
	if isRange && v2 < v1 {
		return fmt.Sprintf("%s range start must not exceed the end (got %q)", name, s)
	}
	return ""
}

// checkAWG3 validates the third-line parameters. hpkSet reports whether the
// config carries S values that must be >= 12 together with the key.
func checkAWG3(hpk, cpad, rekeyAfter, rekeyTimeout, rejectAfter, keepaliveTimeout, maxHsAttempts string, s1, s2, s3, s4 int) string {
	if hpk != "" {
		// 32 bytes, base64, 44 chars ending in '=' — exactly what `awg genkey` prints.
		raw, err := base64.StdEncoding.DecodeString(hpk)
		if err != nil || len(raw) != 32 || !strings.HasSuffix(hpk, "=") || len(hpk) != 44 {
			return "HeaderProtectionKey must be a 32-byte base64 key (44 characters ending in \"=\", the output of `awg genkey`)"
		}
		for _, e := range []struct {
			name string
			v    int
		}{{"S1", s1}, {"S2", s2}, {"S3", s3}, {"S4", s4}} {
			// unset (0) counts as absent — but once the key is set the kernel
			// needs the S padding for the nonce, so an unset S is an error too.
			if e.v < 12 {
				return fmt.Sprintf("%s must be at least 12 when HeaderProtectionKey is set (the header-encryption nonce is taken from the first 12 bytes of the S padding)", e.name)
			}
		}
	}
	for _, e := range []struct{ name, v string }{
		{"ContentPaddingAddition", cpad},
		{"RekeyAfterTime", rekeyAfter},
		{"RekeyTimeout", rekeyTimeout},
		{"RejectAfterTime", rejectAfter},
		{"KeepaliveTimeout", keepaliveTimeout},
		{"MaxHandshakeAttempts", maxHsAttempts},
	} {
		if msg := awgRangeValue(e.name, e.v); msg != "" {
			return msg
		}
	}
	return ""
}

// validateAWGInterface checks the whole interface AWG block. It returns the
// HARD problems (save refused) and the SOFT warnings (saved + shown).
func validateAWGInterface(ifc *store.Interface) (errs []string, warns []string) {
	if ifc.IsAWG != 1 {
		return nil, nil
	}
	if hard, soft := checkAWGJunk(ifc.Jc, ifc.Jmin, ifc.Jmax); hard != "" {
		errs = append(errs, hard)
	} else if soft != "" {
		warns = append(warns, soft)
	}
	if hard, soft := checkAWGSizes(ifc.S1, ifc.S2, ifc.S3, ifc.S4); hard != "" {
		errs = append(errs, hard)
	} else if soft != "" {
		warns = append(warns, soft)
	}
	if msg := checkAWGHeaders([4]string{ifc.H1, ifc.H2, ifc.H3, ifc.H4}); msg != "" {
		errs = append(errs, msg)
	}
	if hard, soft := checkAWGIVals(ifc.I1, ifc.I2, ifc.I3, ifc.I4, ifc.I5); hard != "" {
		errs = append(errs, hard)
	} else if soft != "" {
		warns = append(warns, soft)
	}
	if msg := checkAWG3(ifc.Hpk, ifc.Cpad, ifc.RekeyAfterTime, ifc.RekeyTimeout,
		ifc.RejectAfterTime, ifc.KeepaliveTimeout, ifc.MaxHsAttempts, ifc.S1, ifc.S2, ifc.S3, ifc.S4); msg != "" {
		errs = append(errs, msg)
	}
	return errs, warns
}

// awgChangeBreaksClients reports whether an interface edit changes a
// parameter that must be identical on the server and on every client
// (S1-S4, H1-H4, HeaderProtectionKey, RandomTrailers) or switches the
// interface between WireGuard and AmneziaWG. Such a change disconnects every
// existing user until they re-import their config, so the settings form must
// carry an explicit confirmation.
func awgChangeBreaksClients(oldIsAWG int, oldHpk string, oldRT int, oldS [4]int, oldH [4]string, ifc *store.Interface) bool {
	if oldIsAWG != ifc.IsAWG {
		return true
	}
	if ifc.IsAWG != 1 {
		return false
	}
	newS := [4]int{ifc.S1, ifc.S2, ifc.S3, ifc.S4}
	newH := [4]string{ifc.H1, ifc.H2, ifc.H3, ifc.H4}
	return oldHpk != ifc.Hpk || oldRT != ifc.RandTrailers || oldS != newS || oldH != newH
}

// validateAWGClientOverride checks a per-client override against its own
// bounds AND against the effective values (override or interface default)
// the client config will actually contain. Besides Jc/Jmin/Jmax/I-values it
// validates the per-user AmneziaWG 3.x CLIENT-side options (the five timers,
// ContentPaddingAddition and a PersistentKeepalive range).
func validateAWGClientOverride(ifc *store.Interface, p *store.Peer) (errs []string, warns []string) {
	if ifc.IsAWG != 1 {
		return nil, nil
	}
	for _, e := range []struct {
		name string
		v    int
	}{{"Jc", p.Jc}, {"Jmin", p.Jmin}, {"Jmax", p.Jmax}} {
		if e.v < 0 {
			errs = append(errs, awgJunkErr("override", e.name, e.v, 0, awgJunkSizeMax))
		}
	}
	if len(errs) == 0 {
		if hard, soft := checkAWGJunk(pickInt(p.Jc, ifc.Jc), pickInt(p.Jmin, ifc.Jmin), pickInt(p.Jmax, ifc.Jmax)); hard != "" {
			errs = append(errs, "effective "+hard)
		} else if soft != "" {
			warns = append(warns, "effective "+soft)
		}
	}
	if hard, soft := checkAWGIVals(p.I1, p.I2, p.I3, p.I4, p.I5); hard != "" {
		errs = append(errs, hard)
	} else if soft != "" {
		warns = append(warns, soft)
	}
	if p.Cpad != "" {
		if msg := awgRangeValue("ContentPaddingAddition override", p.Cpad); msg != "" {
			errs = append(errs, msg)
		}
	}
	for _, e := range []struct{ name, v string }{
		{"RekeyAfterTime", p.RekeyAfterTime},
		{"RekeyTimeout", p.RekeyTimeout},
		{"RejectAfterTime", p.RejectAfterTime},
		{"KeepaliveTimeout", p.KeepaliveTimeout},
		{"MaxHandshakeAttempts", p.MaxHsAttempts},
	} {
		if msg := awgRangeValue(e.name, e.v); msg != "" {
			errs = append(errs, msg)
		}
	}
	if msg := awgKeepaliveRange(p.KeepaliveRange); msg != "" {
		errs = append(errs, msg)
	}
	return errs, warns
}

// awgKeepaliveRange validates a per-user AWG 3.x PersistentKeepalive range.
// Unlike the other timers a keepalive of 0 means "off", so a range that
// starts at 0 is almost certainly a typo — the field should be left empty.
func awgKeepaliveRange(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if msg := awgRangeValue("PersistentKeepalive range", s); msg != "" {
		return msg
	}
	loStr, _, _ := strings.Cut(s, "-")
	lo, err := strconv.ParseInt(strings.TrimSpace(loStr), 10, 64)
	if err != nil || lo < 1 {
		return "PersistentKeepalive range must start at 1 or higher (0 disables keepalive — leave the field empty instead)"
	}
	return ""
}

// awgErrorsToFlash joins hard validation problems for the error flash.
func awgErrorsToFlash(errs []string) string {
	return strings.Join(errs, "; ")
}

// awgWarnsToFlash joins soft warnings for the warning flash.
func awgWarnsToFlash(warns []string) string {
	return strings.Join(warns, "; ")
}

// GenerateHPK creates a fresh HeaderProtectionKey: 32 random bytes, base64
// (44 chars ending in "=", the `awg genkey` output format).
func GenerateHPK() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// defaultAWG3Profile fills a brand-new AWG interface with the current
// AmneziaWG 3.1 installer profile: a fresh 2.0 parameter set (preset
// "default" ranges) plus the two third-line additions the installer sets
// (HeaderProtectionKey + ContentPaddingAddition). H1..H4 become 1..4 — with
// the key in place, header encryption already hides the message type, so
// random ranges would add nothing. Imported interfaces are NEVER touched.
func defaultAWG3Profile(ifc *store.Interface) {
	ifc.Jc = randInt(3, 6)
	ifc.Jmin = randInt(40, 89)
	ifc.Jmax = ifc.Jmin + randInt(50, 250)
	ifc.S1 = randInt(15, 150)
	ifc.S2 = randInt(15, 150)
	if ifc.S2 == ifc.S1+56 {
		ifc.S2 = ifc.S2%149 + 15 // any value != S1+56 inside 15..150
	}
	ifc.S3 = randInt(12, 55)
	for {
		ifc.S4 = randInt(12, 27)
		if ifc.S4 != 16 {
			break
		}
	}
	ifc.H1, ifc.H2, ifc.H3, ifc.H4 = "1", "2", "3", "4"
	if hpk, err := GenerateHPK(); err == nil {
		ifc.Hpk = hpk
	}
	ifc.Cpad = "32-128"
}

func randInt(lo, hi int) int {
	n, _ := rand.Int(rand.Reader, big.NewInt(int64(hi-lo+1)))
	return lo + int(n.Int64())
}
