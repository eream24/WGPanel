package proc

import (
	"os/exec"
	"sync"
	"sync/atomic"
	"testing"
)

type raceLog struct{}

func (raceLog) Printf(string, ...any) {}

// Short commands (`ip link show`, `awg show dump`) started through StartWait while the
// reaper is running must NEVER fail with "waitid: no child processes": before the spawn
// lock, the reaper collected a child that was still being created/registered and the
// command's own Wait() lost its exit status (0.3% with one worker, ~6% with four).
func TestReaperNeverStealsAnOwnShortCommand(t *testing.T) {
	StartReaper(raceLog{})
	const workers, perWorker = 4, 800
	var fails, total int64
	var first atomic.Value
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				err := StartWait(exec.Command("/bin/true"))
				atomic.AddInt64(&total, 1)
				if err != nil {
					atomic.AddInt64(&fails, 1)
					first.Store(err.Error())
				}
			}
		}()
	}
	wg.Wait()
	if fails != 0 {
		s, _ := first.Load().(string)
		t.Fatalf("%d of %d commands failed because the reaper stole their exit status (e.g. %q)", fails, total, s)
	}
}
