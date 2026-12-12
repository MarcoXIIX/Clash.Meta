//go:build with_gvisor && !no_tailscale

package outbound

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/tailscale/ipn"
	"github.com/metacubex/tailscale/ipn/store/mem"
	"github.com/metacubex/tailscale/types/key"
	"github.com/metacubex/tailscale/types/persist"
	"golang.org/x/crypto/nacl/box"
)

// profile writes a login profile into store the way the engine does: the
// profile under the list of known ones, its prefs under the profile's key.
func profile(t *testing.T, store ipn.StateStore, id string, private key.NodePrivate) {
	t.Helper()
	profiles := map[ipn.ProfileID]*ipn.LoginProfile{}
	if known, err := store.ReadState(ipn.KnownProfilesStateKey); err == nil {
		if err = json.Unmarshal(known, &profiles); err != nil {
			t.Fatal(err)
		}
	}
	stateKey := ipn.StateKey("profile-" + id)
	profiles[ipn.ProfileID(id)] = &ipn.LoginProfile{ID: ipn.ProfileID(id), Key: stateKey}
	known, err := json.Marshal(profiles)
	if err != nil {
		t.Fatal(err)
	}
	prefs := ipn.NewPrefs()
	prefs.Persist = &persist.Persist{PrivateNodeKey: private}
	if err = store.WriteState(ipn.KnownProfilesStateKey, known); err != nil {
		t.Fatal(err)
	}
	if err = store.WriteState(stateKey, prefs.ToBytes()); err != nil {
		t.Fatal(err)
	}
}

func TestTailscaleNodeKeyIsReadFromTheEnginesState(t *testing.T) {
	store := new(mem.Store)
	if _, err := tailscaleNodePrivate(store, key.NewNode().Public()); !errors.Is(err, ErrTailscaleNoNodeKey) {
		t.Fatalf("an empty state gave %v", err)
	}

	replaced, current := key.NewNode(), key.NewNode()
	profile(t, store, "0001", replaced)
	profile(t, store, "0002", current)
	got, err := tailscaleNodePrivate(store, current.Public())
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(current) {
		t.Fatal("not the key the engine is signed in with")
	}

	_, err = tailscaleNodePrivate(store, key.NewNode().Public())
	if !errors.Is(err, ErrTailscaleNoNodeKey) {
		t.Fatalf("a key the state does not hold gave %v", err)
	}
	if _, err = tailscaleNodePrivate(nil, current.Public()); !errors.Is(err, ErrTailscaleNoNodeKey) {
		t.Fatalf("no state gave %v", err)
	}
}

func TestTailscaleSealedOpensForThePeerOnly(t *testing.T) {
	a, b, stranger := key.NewNode(), key.NewNode(), key.NewNode()
	clear := []byte(`{"op":"state","at":1765500000}`)

	sealed, err := tailscaleSeal(a, b.Public().String(), clear)
	if err != nil {
		t.Fatal(err)
	}
	got, err := tailscaleOpen(b, a.Public().String(), sealed)
	if err != nil || !bytes.Equal(got, clear) {
		t.Fatalf("%q %v", got, err)
	}
	if _, err = tailscaleOpen(stranger, a.Public().String(), sealed); !errors.Is(err, ErrTailscaleNotOpened) {
		t.Fatalf("a stranger opened it: %v", err)
	}
	if _, err = tailscaleOpen(b, stranger.Public().String(), sealed); !errors.Is(err, ErrTailscaleNotOpened) {
		t.Fatalf("it opened as coming from someone else: %v", err)
	}
	sealed[len(sealed)-1] ^= 1
	if _, err = tailscaleOpen(b, a.Public().String(), sealed); !errors.Is(err, ErrTailscaleNotOpened) {
		t.Fatalf("a changed box opened: %v", err)
	}
	if _, err = tailscaleOpen(b, a.Public().String(), sealed[:10]); !errors.Is(err, ErrTailscaleNotOpened) {
		t.Fatalf("a short box opened: %v", err)
	}
}

// The contact service is a program of its own and opens the box with
// nothing but the two keys: 24 bytes of nonce, then a NaCl box.
func TestTailscaleSealedIsAPlainNaClBox(t *testing.T) {
	a, b := key.NewNode(), key.NewNode()
	clear := []byte("hello")
	sealed, err := tailscaleSeal(a, b.Public().String(), clear)
	if err != nil {
		t.Fatal(err)
	}
	from, to := a.Public().Raw32(), b.Raw32()
	got, ok := box.Open(nil, sealed[24:], (*[24]byte)(sealed), &from, &to)
	if !ok || !bytes.Equal(got, clear) {
		t.Fatalf("%q %v", got, ok)
	}

	var nonce [24]byte
	nonce[0] = 7
	back := box.Seal(nonce[:], clear, &nonce, &from, &to)
	if got, err = tailscaleOpen(a, b.Public().String(), back); err != nil || !bytes.Equal(got, clear) {
		t.Fatalf("%q %v", got, err)
	}
}

func TestTailscaleSealNamesNoKeyWhenItFails(t *testing.T) {
	own := key.NewNode()
	for _, peer := range []string{
		"", "nodekey:", "nodekey:zz", strings.Repeat("0", 64),
		"nodekey:" + strings.Repeat("0", 64),
		"privkey:" + own.UntypedHexString(),
	} {
		_, err := tailscaleSeal(own, peer, []byte("x"))
		if !errors.Is(err, ErrTailscaleBadPeerKey) {
			t.Errorf("%q: %v", peer, err)
		}
		if err != nil && peer != "" && strings.Contains(err.Error(), peer) {
			t.Errorf("the error repeats %q", peer)
		}
		if _, err = tailscaleOpen(own, peer, make([]byte, 64)); !errors.Is(err, ErrTailscaleBadPeerKey) {
			t.Errorf("open %q: %v", peer, err)
		}
	}
}

// Two engines against a real coordination server, each sealing with the key
// it signed in with. Needs what TestTailscaleListenAcceptsPeer needs and is
// skipped without it.
func TestTailscaleEnginesSealForEachOther(t *testing.T) {
	control := os.Getenv("GG_TS_CONTROL_URL")
	keyA := readKey(t, "GG_TS_AUTHKEY_A")
	keyB := readKey(t, "GG_TS_AUTHKEY_B")
	if control == "" || keyA == "" || keyB == "" {
		t.Skip("no coordination server given")
	}
	C.SetHomeDir(t.TempDir())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	node := func(name, authKey string) (*Tailscale, string) {
		ts, err := NewTailscale(TailscaleOption{
			Name: name, Hostname: name, AuthKey: authKey,
			ControlURL: control, StateDir: name, Ephemeral: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ts.Close() })
		if err = ts.Start(ctx); err != nil {
			t.Fatal(err)
		}
		return ts, waitNodeKey(ctx, t, ts)
	}
	a, publicA := node("gg-seal-a", keyA)
	b, publicB := node("gg-seal-b", keyB)

	clear := []byte("for b only")
	sealed, err := a.Seal(ctx, publicB, clear)
	if err != nil {
		t.Fatal(err)
	}
	got, err := b.Open(ctx, publicA, sealed)
	if err != nil || !bytes.Equal(got, clear) {
		t.Fatalf("%q %v", got, err)
	}
	if _, err = a.Open(ctx, publicA, sealed); !errors.Is(err, ErrTailscaleNotOpened) {
		t.Fatalf("the sealing engine opened its own box: %v", err)
	}
}
