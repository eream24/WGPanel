// Package doctor implements the `wgpanel doctor` self-diagnosis command.
//
// It walks the whole connection chain — database, config file, kernel
// device, toolchain, kernel module, hooks — and reports the FIRST place
// where "existing clients cannot connect" breaks:
//
//	panel.db → wg0.conf → kernel device → listen port → peers/PSK → module
//
// Every finding is printed as PASS / WARN / FAIL with a plain explanation
// and, for failures, an actionable FIX hint. Exit code: 0 = no failures,
// 1 = at least one FAIL.
package doctor

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"wgpanel/internal/store"
	"wgpanel/internal/wg"
)

type severity int

const (
	sevPass severity = iota
	sevWarn
	sevFail
	sevInfo
)

type finding struct {
	sev  severity
	text string
	fix  string
}

func (f finding) render() string {
	icon := "i   "
	switch f.sev {
	case sevPass:
		icon = "ok  "
	case sevWarn:
		icon = "WARN"
	case sevFail:
		icon = "FAIL"
	}
	s := fmt.Sprintf("  [%s] %s", icon, f.text)
	if f.fix != "" {
		s += "\n         FIX: " + f.fix
	}
	return s
}

// Options configures one doctor run.
type Options struct {
	DataDir string
	Mock    bool
	// WGBinEnv is the raw WGPANEL_WG_BIN env value ("auto" when unset).
	WGBinEnv string
}

type reporter struct {
	fails int
	warns int
}

func (r *reporter) emit(f finding) {
	fmt.Println(f.render())
	switch f.sev {
	case sevFail:
		r.fails++
	case sevWarn:
		r.warns++
	}
}

func (r *reporter) pass(text string)      { r.emit(finding{sevPass, text, ""}) }
func (r *reporter) info(text string)      { r.emit(finding{sevInfo, text, ""}) }
func (r *reporter) warn(text, fix string) { r.emit(finding{sevWarn, text, fix}) }
func (r *reporter) fail(text, fix string) { r.emit(finding{sevFail, text, fix}) }

// Run executes all checks and prints the report. It returns the number of
// FAIL findings (the process exit code).
func Run(opts Options) int {
	rep := &reporter{}
	fail := rep.fail
	warn := rep.warn
	pass := rep.pass
	info := rep.info

	fmt.Println("wgpanel doctor — connection chain diagnosis")
	fmt.Println("chain: panel.db -> wg0.conf -> kernel device -> listen port -> peers -> module")
	fmt.Println()

	// ---- 1. database ----------------------------------------------------
	dbPath := filepath.Join(opts.DataDir, "panel.db")
	if _, err := os.Stat(dbPath); err != nil {
		fail(fmt.Sprintf("panel.db not found at %s — the panel has no users at all", dbPath),
			"mount the volume that contains panel.db (see run.sh CONFIG_DIR) or re-run the import")
	} else {
		pass(fmt.Sprintf("panel.db found (%s)", dbPath))
		st, err := store.Open(dbPath)
		if err != nil {
			fail(fmt.Sprintf("panel.db cannot be opened: %v", err),
				"check the docker logs for the full migration error; restore the backup from Settings -> Download database backup")
		} else {
			defer st.Close()
			var v int
			_ = st.DB.QueryRow("PRAGMA user_version").Scan(&v)
			info(fmt.Sprintf("schema version: %d", v))

			ifcs, err := st.ListInterfaces()
			if err != nil {
				fail(fmt.Sprintf("interfaces table unreadable: %v", err), "")
			} else {
				nPeers := 0
				nEnabled := 0
				for i := range ifcs {
					ps, _ := st.ListPeers(ifcs[i].ID)
					nPeers += len(ps)
					for _, p := range ps {
						if p.Enabled == 1 {
							nEnabled++
						}
					}
				}
				pass(fmt.Sprintf("database has %d interface(s), %d peer(s) (%d enabled)", len(ifcs), nPeers, nEnabled))

				// the "refused auto-import" state: DB empty but the import
				// marker proves a previous import existed
				if len(ifcs) == 0 {
					marker := filepath.Join(opts.DataDir, ".panel-imported")
					wgEasy := filepath.Join(opts.DataDir, "wg-easy.db")
					_, mErr := os.Stat(marker)
					_, wErr := os.Stat(wgEasy)
					if mErr == nil && wErr == nil {
						fail("panel.db has NO interfaces but a previous import marker exists — the panel booted with an empty/wrong database and refused to re-import (this is the auto-import guard)",
							"restore panel.db from a backup, or delete "+marker+" to allow a fresh auto-import, or run: docker exec wgpanel /app/wgpanel import --force")
					}
				}
			}
			host, _ := st.GetSetting(store.KeyEndpointHost, "")
			if host == "" {
				warn("no endpoint host is configured — freshly downloaded client configs use the panel's request host",
					"set it under Settings (the public host/IP clients use to connect)")
			} else {
				info("endpoint host for client configs: " + host)
			}

			// ---- 2. toolchain + kernel module ------------------------------
			isAWG := false
			toolOK := false
			if !opts.Mock {
				detected, derr := wg.Detect()
				if derr != nil {
					fail("neither 'awg' nor 'wg' found in PATH — nothing can manage the kernel device",
						"rebuild the image (the Dockerfile ships both toolchains)")
				} else {
					toolOK = true
					pass(fmt.Sprintf("toolchain detected: %s", map[bool]string{true: "awg (AmneziaWG)", false: "wg (WireGuard)"}[detected]))
				}
				switch opts.WGBinEnv {
				case "wg":
					isAWG = false
					info("WGPANEL_WG_BIN=wg forces the plain WireGuard toolchain")
				case "awg":
					isAWG = true
					info("WGPANEL_WG_BIN=awg forces the AmneziaWG toolchain")
				default:
					isAWG = detected
				}
				// third-line (AWG 3.x) capability of the toolchain
				r := wg.NewRunner("", isAWG, false)
				if ok, ver := r.AWG3Support(); ok {
					pass(fmt.Sprintf("AWG 3 parameters supported by the toolchain (%s)", ver))
				} else {
					info(fmt.Sprintf("toolchain (%s) does NOT support AWG 3 parameters (HeaderProtectionKey, ContentPaddingAddition, randomized timers) — they are stored but not applied to the kernel", ver))
				}
			} else {
				info("mock mode — kernel/device checks are skipped")
			}

			// ---- 3. per-interface chain: conf file -> device -> peers ------
			for i := range ifcs {
				ifc := &ifcs[i]
				fmt.Println()
				fmt.Printf("interface %q (device %s, port %d, enabled=%v, AWG=%v)\n",
					ifc.Name, ifc.Device, ifc.ListenPort, ifc.Enabled == 1, ifc.IsAWG == 1)
				if ifc.Enabled == 0 {
					warn("interface is DISABLED in the panel — nothing is brought up for it",
						"enable it on the Settings page if this is the production interface")
				}
				if ifc.IsAWG == 1 && !opts.Mock && toolOK && !isAWG {
					fail("interface requires the AmneziaWG toolchain (Jc/S1/H1 params) but the effective toolchain is plain 'wg' — syncconf will reject the config",
						"set WGPANEL_WG_BIN=awg (or remove the override) and restart the container")
				}
				if ifc.IsAWG == 1 && !opts.Mock && toolOK {
					checkModule(isAWG, pass, warn, fail)
				}

				confPath := filepath.Join(opts.DataDir, ifc.Device+".conf")
				raw, err := os.ReadFile(confPath)
				if err != nil {
					fail(fmt.Sprintf("%s is missing — the device was never brought up from this data dir", confPath),
						"press Apply in the panel, or restart the container (BringUpAll regenerates it)")
				} else {
					pass(fmt.Sprintf("%s present", confPath))
					parsed, perr := wg.ParseConf(string(raw))
					if perr != nil {
						fail(fmt.Sprintf("%s cannot be parsed: %v", confPath, perr), "press Apply in the panel to regenerate it")
					} else {
						// server private key: DB vs conf file — a mismatch means
						// the server presents a DIFFERENT key than the clients
						// have in their configs -> every old handshake fails
						confPriv := parsed.Interface.First("PrivateKey")
						if confPriv != "" && confPriv != ifc.PrivateKey {
							fail("server private key in "+confPath+" differs from panel.db — clients configured with the OLD server public key can never handshake",
								"press Apply in the panel (regenerates the conf from the DB); if the DB key is the wrong one, restore panel.db from backup")
						} else {
							pass("server private key in the conf file matches the database")
						}
						confPort := parsed.Interface.First("ListenPort")
						if confPort != "" && confPort != fmt.Sprintf("%d", ifc.ListenPort) {
							fail(fmt.Sprintf("listen port in the conf file (%s) differs from the database (%d) — clients dial the old port", confPort, ifc.ListenPort),
								"press Apply in the panel to regenerate the conf from the database")
						}
						confPeers := map[string]bool{}
						pskMismatch := []string{}
						for _, ps := range parsed.Peers {
							confPeers[ps.First("PublicKey")] = true
						}
						dbPeers, _ := st.ListPeers(ifc.ID)
						missing := []string{}
						for _, p := range dbPeers {
							if p.Enabled != 1 {
								continue
							}
							if !confPeers[p.PublicKey] {
								missing = append(missing, p.Name)
								continue
							}
							for _, ps := range parsed.Peers {
								if ps.First("PublicKey") == p.PublicKey {
									cp := ps.First("PresharedKey")
									if cp != p.PresharedKey && !(cp == "" && p.PresharedKey == "") {
										pskMismatch = append(pskMismatch, p.Name)
									}
								}
							}
						}
						if len(missing) > 0 {
							fail(fmt.Sprintf("enabled user(s) missing from the conf file: %s — the kernel cannot know them, their handshakes fail", strings.Join(missing, ", ")),
								"press Apply in the panel (syncconf re-adds every enabled user)")
						} else if len(dbPeers) > 0 {
							pass("every enabled user is present in the conf file")
						}
						if len(pskMismatch) > 0 {
							fail(fmt.Sprintf("preshared key mismatch between the conf file and the database for: %s — handshakes of these users fail silently", strings.Join(pskMismatch, ", ")),
								"press Apply in the panel; if the clients hold the OLD PSK, set the peer's PSK back or re-send the config")
						}
						// hook targets
						for _, hook := range parsed.Interface.All("PostUp") {
							checkHookTarget(hook, "PostUp", warn)
						}
						for _, hook := range parsed.Interface.All("PreUp") {
							checkHookTarget(hook, "PreUp", warn)
						}
					}
				}

				// ---- kernel device state (real mode only) ----------------
				if opts.Mock {
					fmt.Println("  [i   ] kernel checks skipped (mock mode)")
					continue
				}
				r := wg.NewRunner(opts.DataDir, isAWG, false)
				exists, derr := r.DeviceExists(ifc.Device)
				if derr != nil {
					fail(fmt.Sprintf("cannot check whether device %s exists: %v", ifc.Device, derr),
						"the panel could not even start 'ip link show' — check the environment (task limits, ulimit -u, cgroup pids.max) and retry")
					continue
				}
				if !exists {
					fail(fmt.Sprintf("device %s does NOT exist in the kernel — the tunnel is down, nothing can connect", ifc.Device),
						"read the panel logs (docker logs wgpanel) for the BringUpAll error — typically 'Unknown device type' (missing kernel module) or a failed PostUp hook; press Apply to retry")
					continue
				}
				pass(fmt.Sprintf("device %s exists in the kernel", ifc.Device))
				iswg, werr := r.IsWGDevice(ifc.Device)
				if werr != nil {
					fail(fmt.Sprintf("cannot probe %s: %v", ifc.Device, werr), "")
					continue
				}
				if !iswg {
					fail(fmt.Sprintf("device %s exists but is NOT a WireGuard/AmneziaWG device (wrong device name?)", ifc.Device),
						"check the device name on the interface's Settings page")
					continue
				}
				dump, peers, err := r.ShowDump(ifc.Device)
				if err != nil {
					fail(fmt.Sprintf("cannot read the kernel state of %s: %v", ifc.Device, err), "")
					continue
				}
				if dump.PublicKey != ifc.PublicKey {
					fail("the RUNNING device uses a DIFFERENT public key than the database — clients configured with the DB key fail the handshake",
						"press Apply in the panel (syncconf re-sets the private key), then restart the client app")
				} else {
					pass("running device private key matches the database")
				}
				if dump.ListenPort != ifc.ListenPort {
					fail(fmt.Sprintf("the RUNNING device listens on port %d but clients dial %d — no handshake can arrive", dump.ListenPort, ifc.ListenPort),
						"press Apply in the panel; make sure docker publishes the same UDP port (-p <port>:<port>/udp)")
				} else {
					pass(fmt.Sprintf("running device listens on UDP %d (same as the database)", ifc.ListenPort))
				}
				// enabled peers present in the KERNEL + handshake recency
				inKernel := map[string]int64{}
				for _, pd := range peers {
					inKernel[pd.PublicKey] = pd.LastHandshake
				}
				dbPeers2, _ := st.ListPeers(ifc.ID)
				missK := []string{}
				online := 0
				never := 0
				for _, p := range dbPeers2 {
					if p.Enabled != 1 {
						continue
					}
					hs, ok := inKernel[p.PublicKey]
					if !ok {
						missK = append(missK, p.Name)
						continue
					}
					if hs > 0 {
						online++
					} else {
						never++
					}
				}
				if len(missK) > 0 {
					fail(fmt.Sprintf("enabled user(s) are NOT registered on the running device: %s — their handshakes are dropped by the kernel", strings.Join(missK, ", ")),
						"press Apply in the panel (syncconf)")
				} else {
					pass("every enabled user is registered on the running device")
				}
				info(fmt.Sprintf("kernel peer handshakes: %d user(s) with at least one handshake, %d never handshaked", online, never))

				// tc state (informational)
				out, err := exec.Command("tc", "qdisc", "show", "dev", ifc.Device).CombinedOutput()
				if err == nil {
					nHTB := strings.Count(string(out), "qdisc htb")
					nIng := strings.Count(string(out), "qdisc ingress")
					nFC := strings.Count(string(out), "qdisc fq_codel")
					limited := 0
					for _, p := range dbPeers2 {
						if p.Enabled == 1 && p.SpeedMbps > 0 {
							limited++
						}
					}
					if limited == 0 && nHTB == 0 && nIng == 0 {
						info("tc: no shaping (no per-user speed limits set) — expected")
					} else {
						info(fmt.Sprintf("tc: htb=%d fq_codel=%d ingress=%d for %d limited user(s)", nHTB, nFC, nIng, limited))
						if limited > 0 && (nHTB == 0 || nIng == 0) {
							warn("per-user speed limits are configured but the tc tree is missing — limits are not applied (the tunnel still works)",
								"check the dashboard tc warning badges; press Apply to rebuild the tree")
						}
					}
				}
			}
		}
	}

	fmt.Println()
	if rep.fails == 0 {
		if rep.warns == 0 {
			fmt.Println("RESULT: OK — the whole connection chain looks healthy. If clients STILL fail to connect, check the client side (server endpoint/IP/port in the client config, client network) and the docker UDP publish.")
		} else {
			fmt.Printf("RESULT: no hard failures, %d warning(s) — review the WARN lines above.\n", rep.warns)
		}
	} else {
		fmt.Printf("RESULT: %d FAIL, %d WARN — fix the FAIL lines above (each has a FIX hint), then press Apply in the panel or restart the container.\n", rep.fails, rep.warns)
	}
	return rep.fails
}

// checkModule verifies the kernel module / userspace fallback for AWG.
func checkModule(isAWG bool, pass func(string), warn func(string, string), fail func(string, string)) {
	name := "amneziawg"
	if !isAWG {
		name = "wireguard"
	}
	if _, err := os.Stat("/sys/module/" + name); err == nil {
		pass(name + " kernel module is loaded")
		return
	}
	if err := exec.Command("modprobe", name).Run(); err == nil {
		pass(fmt.Sprintf("%s kernel module was missing and is now loaded via modprobe", name))
		return
	}
	if isAWG {
		if _, err := exec.LookPath("amneziawg-go"); err == nil {
			warn(fmt.Sprintf("%s kernel module is NOT loaded — awg-quick will fall back to the amneziawg-go userspace daemon (works, but slower)", name),
				"optional: install the module on the HOST (Ubuntu/Debian: amneziawg from ppa:amnezia/ppa) for kernel-speed throughput")
			return
		}
		fail(fmt.Sprintf("%s kernel module is NOT loaded and no amneziawg-go fallback exists — every 'ip link add type amneziawg' fails with 'Unknown device type' and the tunnel NEVER comes up", name),
			"install the module on the HOST (Ubuntu/Debian: 'apt install amneziawg' from ppa:amnezia/ppa, needs linux-headers-$(uname -r)) or mount /lib/modules into the container, then restart")
		return
	}
	warn(fmt.Sprintf("%s kernel module is not loaded — the interface may fail to come up", name),
		"load it on the host (modprobe wireguard) or mount /lib/modules into the container")
}

// checkHookTarget warns when a PostUp/PreUp hook references an executable
// that does not exist — wg-quick/awg-quick abort the whole 'up' in that case.
func checkHookTarget(hook, kind string, warn func(string, string)) {
	line := strings.TrimSpace(hook)
	if line == "" || !strings.HasPrefix(line, "/") {
		return
	}
	bin := strings.Fields(line)[0]
	fi, err := os.Stat(bin)
	if err != nil {
		warn(fmt.Sprintf("%s hook target %q does not exist — awg-quick/wg-quick will FAIL to bring the interface up (tunnel down!)", kind, bin),
			fmt.Sprintf("mount the script into the container (run.sh POSTUP=...) or fix the %s line on the interface's Settings page", kind))
		return
	}
	if fi.IsDir() {
		warn(fmt.Sprintf("%s hook target %q is a DIRECTORY (typical docker artifact when the host file was missing at container creation)", kind, bin),
			"make sure the host file exists, then recreate the container so the mount binds the file")
		return
	}
	if fi.Mode().Perm()&0o111 == 0 {
		warn(fmt.Sprintf("%s hook target %q is not executable — the hook will fail and abort the interface bring-up", kind, bin),
			fmt.Sprintf("chmod +x on the host file %s", bin))
	}
}
