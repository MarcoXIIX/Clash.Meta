//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	C "github.com/metacubex/mihomo/constant"
)

// socketLog stands in for the host's socket hook, the one that on Android
// keeps a socket out of the VPN: it sees every socket at the moment it is
// opened and never again.
type socketLog struct {
	mu   sync.Mutex
	seen map[string]int
}

func (l *socketLog) install(t *testing.T) {
	previous := dialer.DefaultSocketHook
	dialer.DefaultSocketHook = func(network, address string, conn syscall.RawConn) error {
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.seen == nil {
			l.seen = map[string]int{}
		}
		l.seen[network]++
		return nil
	}
	t.Cleanup(func() { dialer.DefaultSocketHook = previous })
}

func (l *socketLog) count(network string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seen[network]
}

// heldServer accepts connections and answers nothing, as a coordination
// server that a connection stays open to.
type heldServer struct {
	listener net.Listener
	accepted chan net.Conn
}

func holdConnections(t *testing.T) *heldServer {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &heldServer{listener: listener, accepted: make(chan net.Conn, 64)}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			server.accepted <- conn
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		for {
			select {
			case conn := <-server.accepted:
				_ = conn.Close()
			default:
				return
			}
		}
	})
	return server
}

func (s *heldServer) next(t *testing.T, within time.Duration) net.Conn {
	select {
	case conn := <-s.accepted:
		return conn
	case <-time.After(within):
		t.Fatal("the engine did not connect")
		return nil
	}
}

// closedByPeer reports whether the other side closed conn within the time.
func closedByPeer(conn net.Conn, within time.Duration) bool {
	_ = conn.SetReadDeadline(time.Now().Add(within))
	buf := make([]byte, 4096)
	for {
		if _, err := conn.Read(buf); err != nil {
			timeout, ok := err.(net.Error)
			return !ok || !timeout.Timeout()
		}
	}
}

func rebindEngine(t *testing.T, control string) *Tailscale {
	C.SetHomeDir(t.TempDir())
	engine, err := NewTailscale(TailscaleOption{
		Name:       "gg-rebind",
		Hostname:   "gg-rebind",
		ControlURL: control,
		StateDir:   "gg-rebind",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	return engine
}

// The sockets of a running engine are from the moment it started. Rebind
// has to open the UDP sockets anew, so that they pass the host's socket
// hook again, and has to close the TCP connections, so that the engine
// dials them anew. No coordination server is needed: the engine opens its
// sockets and asks for the server's key before it has signed in.
func TestTailscaleRebindOpensTheSocketsAnew(t *testing.T) {
	var sockets socketLog
	sockets.install(t)
	server := holdConnections(t)
	engine := rebindEngine(t, "http://"+server.listener.Addr().String())

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := engine.Start(ctx); err != nil {
		t.Fatal(err)
	}
	udp4 := sockets.count("udp4")
	if udp4 == 0 {
		t.Fatal("the engine opened no UDP socket through the host's dialer")
	}
	held := server.next(t, 30*time.Second)
	defer held.Close()
	before := engine.server.Sys().MagicSock.Get().LocalPort()

	if err := engine.Rebind(ctx); err != nil {
		t.Fatal(err)
	}
	if got := sockets.count("udp4"); got <= udp4 {
		t.Fatalf("udp4 sockets seen by the hook: %d before, %d after the rebind", udp4, got)
	}
	if after := engine.server.Sys().MagicSock.Get().LocalPort(); after != before {
		t.Fatalf("the rebind moved the engine from port %d to %d", before, after)
	}
	if !closedByPeer(held, 10*time.Second) {
		t.Fatal("the connection from before the rebind is still open")
	}
	again := server.next(t, 30*time.Second)
	_ = again.Close()
}

// Before its first socket there is nothing to open anew, and Rebind must
// not start the engine by itself.
func TestTailscaleRebindLeavesAnUnstartedEngineAlone(t *testing.T) {
	var sockets socketLog
	sockets.install(t)
	engine := rebindEngine(t, "http://127.0.0.1:9")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := engine.Rebind(ctx); err != nil {
		t.Fatal(err)
	}
	if got := sockets.count("udp4") + sockets.count("udp6"); got != 0 {
		t.Fatalf("the rebind opened %d sockets on an engine that has not started", got)
	}
}
