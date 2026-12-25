package wg

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A background child that inherited stdout/stderr (amneziawg-go started with LOG_LEVEL set, or a
// PostUp hook that leaves a process running) must not make the command hang: without WaitDelay
// Wait() blocked until that child exited, so the apply froze and the panel never started serving.
func TestRunCmdNotBlockedByBackgroundChildHoldingThePipe(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "pid")
	script := filepath.Join(dir, "quick.sh")
	body := "#!/bin/sh\nsleep 20 &\necho $! > " + pidFile + "\necho started\nexit 0\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if b, err := os.ReadFile(pidFile); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
				if p, err := os.FindProcess(pid); err == nil {
					_ = p.Kill()
				}
			}
		}
	})
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- runCmd(30*time.Second, &out, &out, script) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the command itself succeeded, runCmd must report success: %v", err)
		}
		if !strings.Contains(out.String(), "started") {
			t.Fatalf("output captured before the pipe was cut is lost: %q", out.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("runCmd is still blocked 10s after the command exited: a background child holds the output pipe")
	}
}

// stateful fake tc whose IPv6 u32 filter FAILS (what an IPv4-only host does)
const v6FailTc = `#!/bin/sh
S="$FAKE_TC_STATE"; touch "$S"; echo "$*" >> "$S.log"
case "$1 $2" in
 "qdisc replace") grep -v '^root' "$S" > "$S.t"; mv "$S.t" "$S"; echo "root 1000" >> "$S" ;;
 "qdisc del") if [ "$5" = "root" ]; then grep -v -E '^(root|class|fq|filter)' "$S" > "$S.t"; mv "$S.t" "$S"; else grep -v '^ingress' "$S" > "$S.t"; mv "$S.t" "$S"; fi ;;
 "qdisc add") case "$*" in *ingress*) echo ingress >> "$S";; *fq_codel*) echo fq >> "$S";; esac ;;
 "class add") rate=$(echo "$*" | sed -n 's/.* rate \([^ ]*\) .*/\1/p'); id=$(echo "$*" | sed -n 's/.*classid \([^ ]*\) .*/\1/p'); echo "class $id $rate" >> "$S" ;;
 "filter add") case "$*" in *ipv6*) echo "RTNETLINK answers: Protocol not supported" >&2; exit 2;; esac; echo "filter $*" >> "$S" ;;
 "qdisc show")
   r=$(grep '^root' "$S" | head -1 | awk '{print $2}')
   if [ -n "$r" ]; then printf 'qdisc htb 1: root refcnt 2 r2q 10 default 0x%s direct_packets_stat 0 direct_qlen 1000\n' "$r"; else echo "qdisc noqueue 0: root refcnt 2"; fi
   for _ in $(grep '^fq$' "$S"); do echo "qdisc fq_codel 8000: parent 1:1000 limit 10240p flows 1024"; done
   grep -q '^ingress' "$S" && echo "qdisc ingress ffff: parent ffff:fff1 ----------------" ;;
 "class show") grep '^class' "$S" | while read _ id rate; do u=$(echo $rate | sed 's/gbit/Gbit/;s/mbit/Mbit/'); echo "class htb $id parent 1: prio 0 rate $u ceil $u burst 1250b cburst 1250b"; done ;;
esac
exit 0
`

// One user whose last (IPv6) step fails must stay visible as a failure, but must NOT make the
// panel tear down and rebuild everybody's tree on every reconcile.
func TestPersistentUserFailureDoesNotRebuildTheTree(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	if err := os.WriteFile(filepath.Join(dir, "tc"), []byte(v6FailTc), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_TC_STATE", state)

	r := &Runner{}
	limits := []TcLimit{
		{IPv4: "10.8.0.2", IPv6: "fdcc:ad94:bacf:61a4::cafe:2", Mbps: 5, SeqNo: 1},
		{IPv4: "10.8.0.9", Mbps: 8, SeqNo: 2},
	}
	first := r.ApplySpeedLimits("wg0", limits)
	if first.TreeErr != "" {
		t.Fatalf("tree must be built: %+v", first)
	}
	if _, bad := first.UserErr["10.8.0.2"]; !bad || len(first.UserErr) != 1 {
		t.Fatalf("exactly the IPv6 user must be reported as failed: %+v", first.UserErr)
	}
	for i := 0; i < 3; i++ {
		again := r.ApplySpeedLimits("wg0", limits)
		if _, bad := again.UserErr["10.8.0.2"]; !bad {
			t.Fatalf("sync %d: the failure must stay visible while it persists: %+v", i+2, again)
		}
	}
	log, _ := os.ReadFile(state + ".log")
	if n := strings.Count(string(log), "qdisc replace"); n != 1 {
		t.Fatalf("the tc tree was rebuilt %d times for 4 identical syncs, want 1", n)
	}
}
