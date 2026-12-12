//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/metacubex/tailscale/ipn"
	"github.com/metacubex/tailscale/types/key"
)

// What Seal and Open fail with. None of them carries a key or what was to
// be sealed, so they are safe to log.
var (
	ErrTailscaleNoNodeKey  = errors.New("the engine's state does not hold its node key")
	ErrTailscaleBadPeerKey = errors.New("the peer is not named by a node key")
	ErrTailscaleNotOpened  = errors.New("the box does not open")
)

// Seal wraps clear into a NaCl box from this node's key to the node key
// peer, written as the coordination server writes it ("nodekey:" and 64 hex
// digits): 24 random bytes of nonce, then the box. Only the node that holds
// peer's private half opens it, and it opens only as coming from this node.
// The keys are the ones the coordination server hands out, so whoever
// trusts a list of node keys can exchange sealed messages with those nodes
// without a connection through the tailnet.
func (t *Tailscale) Seal(ctx context.Context, peer string, clear []byte) ([]byte, error) {
	own, err := t.nodePrivate(ctx)
	if err != nil {
		return nil, err
	}
	return tailscaleSeal(own, peer, clear)
}

// Open returns what the node with the key peer sealed for this node.
func (t *Tailscale) Open(ctx context.Context, peer string, sealed []byte) ([]byte, error) {
	own, err := t.nodePrivate(ctx)
	if err != nil {
		return nil, err
	}
	return tailscaleOpen(own, peer, sealed)
}

// nodePrivate asks the engine which node key it is signed in with and takes
// the private half from the engine's state: the engine's own interfaces
// strip it from everything they hand out.
func (t *Tailscale) nodePrivate(ctx context.Context) (key.NodePrivate, error) {
	if err := t.ensureStarted(ctx); err != nil {
		return key.NodePrivate{}, err
	}
	lc, err := t.server.LocalClient()
	if err != nil {
		return key.NodePrivate{}, err
	}
	status, err := lc.StatusWithoutPeers(ctx)
	if err != nil {
		return key.NodePrivate{}, err
	}
	if status.Self == nil || status.Self.PublicKey.IsZero() {
		return key.NodePrivate{}, errors.New("engine has no identity yet")
	}
	return tailscaleNodePrivate(t.server.Store, status.Self.PublicKey)
}

// tailscaleNodePrivate finds the private half of public among the profiles
// in the engine's state. Looking for the key the engine reports, instead of
// taking the profile the state calls current, keeps a key that was replaced
// since from being used: peers would not accept what it seals.
func tailscaleNodePrivate(store ipn.StateStore, public key.NodePublic) (key.NodePrivate, error) {
	if store == nil || public.IsZero() {
		return key.NodePrivate{}, ErrTailscaleNoNodeKey
	}
	known, err := store.ReadState(ipn.KnownProfilesStateKey)
	if err != nil {
		return key.NodePrivate{}, ErrTailscaleNoNodeKey
	}
	var profiles map[ipn.ProfileID]struct{ Key ipn.StateKey }
	if json.Unmarshal(known, &profiles) != nil {
		return key.NodePrivate{}, ErrTailscaleNoNodeKey
	}
	for _, profile := range profiles {
		saved, err := store.ReadState(profile.Key)
		if err != nil {
			continue
		}
		// Only the one field of ipn.Prefs, whose Persist is written as
		// "Config": the rest holds more secrets and a hardware key that
		// does not decode on every platform.
		var prefs struct {
			Config struct{ PrivateNodeKey key.NodePrivate }
		}
		if json.Unmarshal(saved, &prefs) != nil {
			continue
		}
		if private := prefs.Config.PrivateNodeKey; !private.IsZero() && private.Public() == public {
			return private, nil
		}
	}
	return key.NodePrivate{}, ErrTailscaleNoNodeKey
}

func tailscaleSeal(own key.NodePrivate, peer string, clear []byte) ([]byte, error) {
	other, err := tailscalePeerKey(peer)
	if err != nil {
		return nil, err
	}
	return own.SealTo(other, clear), nil
}

func tailscaleOpen(own key.NodePrivate, peer string, sealed []byte) ([]byte, error) {
	other, err := tailscalePeerKey(peer)
	if err != nil {
		return nil, err
	}
	clear, ok := own.OpenFrom(other, sealed)
	if !ok {
		return nil, ErrTailscaleNotOpened
	}
	return clear, nil
}

func tailscalePeerKey(peer string) (key.NodePublic, error) {
	var other key.NodePublic
	if err := other.UnmarshalText([]byte(peer)); err != nil || other.IsZero() {
		return key.NodePublic{}, ErrTailscaleBadPeerKey
	}
	return other, nil
}
