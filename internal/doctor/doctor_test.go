package doctor

import (
	"os"
	"path/filepath"
	"testing"

	"wgpanel/internal/store"
	"wgpanel/internal/wg"
)

// A healthy (mock-mode) setup must produce zero FAIL findings: the database
// and the generated config agree on keys, port, peers and PSKs.
func TestDoctorHealthyMock(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := wg.GeneratePrivateKey()
	pub, _ := wg.PublicKeyFromPrivate(priv)
	psk, _ := wg.GeneratePSK()
	peerPriv, _ := wg.GeneratePrivateKey()
	peerPub, _ := wg.PublicKeyFromPrivate(peerPriv)
	ifc := &store.Interface{
		Name: "wg0", Device: "wg0", ListenPort: 7745,
		PrivateKey: priv, PublicKey: pub,
		Address: "10.7.0.1/24", IPv4CIDR: "10.7.0.0/24",
		IsAWG: 1, Jc: 7, Jmin: 10, Jmax: 1000, S1: 128, S2: 56,
		H1: "1", H2: "2", H3: "3", H4: "4",
		Enabled: 1,
	}
	id, err := st.CreateInterface(ifc)
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.CreatePeer(&store.Peer{
		InterfaceID: id, Name: "alice",
		PublicKey: peerPub, PrivateKey: peerPriv, PresharedKey: psk,
		AllowedIPs: "10.7.0.2/32", IPv4Address: "10.7.0.2",
		Enabled: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	st.Close()

	conf := wg.GenerateFullConf(wg.Interface{
		Name: "wg0", Device: "wg0", ListenPort: 7745,
		PrivateKey: priv, PublicKey: pub,
		Address: "10.7.0.1/24", IsAWG: true,
		AWG: wg.AWGParams{Jc: 7, Jmin: 10, Jmax: 1000, S1: 128, S2: 56, H1: "1", H2: "2", H3: "3", H4: "4"},
	}, []wg.PeerConf{{
		Name: "alice", PublicKey: peerPub, PresharedKey: psk, AllowedIPs: "10.7.0.2/32",
	}})
	if err := os.WriteFile(filepath.Join(dir, "wg0.conf"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}

	n := Run(Options{DataDir: dir, Mock: true})
	if n != 0 {
		t.Fatalf("healthy mock setup must report 0 failures, got %d", n)
	}
}

// A tampered conf (different server key) must be reported as FAIL — this is
// exactly the state in which "old clients cannot connect anymore".
func TestDoctorDetectsKeyMismatch(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := wg.GeneratePrivateKey()
	pub, _ := wg.PublicKeyFromPrivate(priv)
	peerPriv, _ := wg.GeneratePrivateKey()
	peerPub, _ := wg.PublicKeyFromPrivate(peerPriv)
	id, _ := st.CreateInterface(&store.Interface{
		Name: "wg0", Device: "wg0", ListenPort: 7745,
		PrivateKey: priv, PublicKey: pub,
		Address: "10.7.0.1/24", Enabled: 1,
	})
	_, _ = st.CreatePeer(&store.Peer{
		InterfaceID: id, Name: "alice",
		PublicKey: peerPub, PrivateKey: peerPriv,
		AllowedIPs: "10.7.0.2/32", IPv4Address: "10.7.0.2",
		Enabled: 1,
	})
	st.Close()

	otherPriv, _ := wg.GeneratePrivateKey()
	conf := wg.GenerateFullConf(wg.Interface{
		Name: "wg0", Device: "wg0", ListenPort: 7745,
		PrivateKey: otherPriv, Address: "10.7.0.1/24",
	}, []wg.PeerConf{{Name: "alice", PublicKey: peerPub, AllowedIPs: "10.7.0.2/32"}})
	if err := os.WriteFile(filepath.Join(dir, "wg0.conf"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}

	n := Run(Options{DataDir: dir, Mock: true})
	if n == 0 {
		t.Fatal("conf with a different server key must FAIL")
	}
}
