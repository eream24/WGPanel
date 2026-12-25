package poller

import (
	"testing"
	"time"

	"wgpanel/internal/store"
)

func mkIfc(t *testing.T, st *store.Store, enabled int) *store.Interface {
	t.Helper()
	ifc := &store.Interface{
		Name: "wg0", Device: "wg0", ListenPort: 7745, PrivateKey: "P", PublicKey: "P",
		Address: "10.7.0.1/24", IPv4CIDR: "10.7.0.0/24", Enabled: enabled,
	}
	id, err := st.CreateInterface(ifc)
	if err != nil {
		t.Fatal(err)
	}
	ifc.ID = id
	return ifc
}

// A device that disappears AFTER a successful apply (userspace daemon killed, `ip link del`)
// used to stay down until an admin pressed Apply; the poller only logged "dump failed".
func TestPollerRestoresAVanishedDevice(t *testing.T) {
	st, runner, pl, _ := setup(t)
	ifc := mkIfc(t, st, 1)
	if err := pl.Apply.ReconcileInterface(ifc); err != nil {
		t.Fatal(err)
	}
	if ok, _ := runner.DeviceExists("wg0"); !ok {
		t.Fatal("precondition: device must be up")
	}
	runner.MockRemoveDevice("wg0")
	pl.tick(time.Now())
	if ok, _ := runner.DeviceExists("wg0"); !ok {
		t.Fatal("an enabled interface whose device vanished must be brought back by the poller")
	}
}

func TestPollerLeavesADisabledInterfaceAlone(t *testing.T) {
	st, runner, pl, _ := setup(t)
	mkIfc(t, st, 0)
	pl.tick(time.Now())
	if ok, _ := runner.DeviceExists("wg0"); ok {
		t.Fatal("an interface the admin disabled must stay down")
	}
}

func TestShutdownPollDoesNotBringInterfacesUp(t *testing.T) {
	st, runner, pl, _ := setup(t)
	mkIfc(t, st, 1)
	pl.FinalPoll()
	if ok, _ := runner.DeviceExists("wg0"); ok {
		t.Fatal("the final poll at shutdown must not start bringing an interface up")
	}
}
