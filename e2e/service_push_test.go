package e2e

import (
	"context"
	"net"
	"testing"
	"time"

	"natproxy/internal/wire"
)

// nextNonPing reads control messages until a non-ping message arrives.
func nextNonPing(t *testing.T, conn *wire.Conn, nc net.Conn, timeout time.Duration) *wire.Message {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		_ = nc.SetReadDeadline(deadline)
		m, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("read control message: %v", err)
		}
		if m.Type == "ping" {
			continue
		}
		return m
	}
}

func serviceNames(svcs []wire.ServiceInfo) map[string]bool {
	out := make(map[string]bool, len(svcs))
	for _, s := range svcs {
		out[s.Name] = true
	}
	return out
}

// A service added or disabled in the admin service management reaches both
// the sender (client) and the receiver over an unsolicited "services" push.
func TestServiceChangePushesToSenderAndReceiver(t *testing.T) {
	e := newEnv(t)
	key := e.createKey("pushkey", svcSpec{Name: "svc1", Protocol: "tcp", TargetHost: "127.0.0.1", TargetPort: 22})

	// raw client (sender) connection
	cnc, err := wire.Dial(e.control, wire.DialOptions{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer cnc.Close()
	cc := wire.NewConn(cnc)
	if err := cc.WriteMessage(&wire.Message{Type: "auth", Role: "client", Token: key.Token}); err != nil {
		t.Fatal(err)
	}
	hello := nextNonPing(t, cc, cnc, 3*time.Second)
	if hello.Type != "auth_ok" || len(hello.Services) != 1 {
		t.Fatalf("client auth_ok: %+v", hello)
	}

	// raw receiver connection
	rnc, err := wire.Dial(e.control, wire.DialOptions{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer rnc.Close()
	rc := wire.NewConn(rnc)
	if err := rc.WriteMessage(&wire.Message{Type: "auth", Role: "receiver", Token: e.receiverToken}); err != nil {
		t.Fatal(err)
	}
	if m := nextNonPing(t, rc, rnc, 3*time.Second); m.Type != "auth_ok" {
		t.Fatalf("receiver auth: %+v", m)
	}

	// --- admin adds a service: both peers should get a fresh list ---
	e.addService(key.ID, svcSpec{Name: "svc2", Protocol: "tcp", TargetHost: "127.0.0.1", TargetPort: 23})

	cm := nextNonPing(t, cc, cnc, 3*time.Second)
	if cm.Type != "services" || len(cm.Services) != 2 {
		t.Fatalf("client push after add: %+v", cm)
	}
	if names := serviceNames(cm.Services); !names["svc1"] || !names["svc2"] {
		t.Fatalf("client push after add is missing services: %v", names)
	}

	rm := nextNonPing(t, rc, rnc, 3*time.Second)
	if rm.Type != "services" {
		t.Fatalf("receiver push after add: %+v", rm)
	}
	if names := serviceNames(rm.Services); !names["svc2"] {
		t.Fatalf("receiver push after add is missing svc2: %v", names)
	}

	// --- admin disables svc1: it disappears from both lists ---
	status, b := e.api("PATCH", "/api/keys/"+key.ID+"/services/"+key.Services[0].ID, e.adminToken, map[string]any{"enabled": false})
	if status != 200 {
		t.Fatalf("disable service: %d %s", status, b)
	}

	cm = nextNonPing(t, cc, cnc, 3*time.Second)
	if cm.Type != "services" {
		t.Fatalf("client push after disable: %+v", cm)
	}
	if names := serviceNames(cm.Services); names["svc1"] || !names["svc2"] {
		t.Fatalf("disabled svc1 should be hidden from client: %v", names)
	}

	rm = nextNonPing(t, rc, rnc, 3*time.Second)
	if rm.Type != "services" {
		t.Fatalf("receiver push after disable: %+v", rm)
	}
	if names := serviceNames(rm.Services); names["svc1"] || !names["svc2"] {
		t.Fatalf("disabled svc1 should be hidden from receiver: %v", names)
	}
}

// Disabling a service stops any local mapping the receiver had for it.
func TestServiceDisableStopsReceiverMapping(t *testing.T) {
	e := newEnv(t)
	key := e.createKey("stopmap", svcSpec{Name: "webpush", Protocol: "tcp", TargetHost: "127.0.0.1", TargetPort: 22})

	rx, cancel := startReceiver(e)
	defer cancel()

	mi, err := rx.AddMapping(context.Background(), "webpush", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("AddMapping: %v", err)
	}
	if len(rx.MappingList()) != 1 {
		t.Fatalf("mapping not registered: %+v", rx.MappingList())
	}
	status, b := e.api("PATCH", "/api/keys/"+key.ID+"/services/"+key.Services[0].ID, e.adminToken, map[string]any{"enabled": false})
	if status != 200 {
		t.Fatalf("disable service: %d %s", status, b)
	}
	waitFor(t, 3*time.Second, "receiver mapping stopped after service disable", func() bool {
		return len(rx.MappingList()) == 0
	})
	if _, err := net.DialTimeout("tcp", mi.LocalAddr, 300*time.Millisecond); err == nil {
		t.Fatal("local mapping listener should be closed after service disable")
	}
}

// Re-mapping a service should reuse the local port from last time.
func TestReceiverMappingReusesLocalPort(t *testing.T) {
	e := newEnv(t)
	e.createKey("portcache", svcSpec{Name: "portcache-svc", Protocol: "tcp", TargetHost: "127.0.0.1", TargetPort: 22})

	rx, cancel := startReceiver(e)
	defer cancel()

	first, err := rx.AddMapping(context.Background(), "portcache-svc", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if !rx.RemoveMapping(first.ID) {
		t.Fatal("RemoveMapping returned false")
	}
	second, err := rx.AddMapping(context.Background(), "portcache-svc", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if second.LocalAddr != first.LocalAddr {
		t.Fatalf("re-mapped local addr = %s, want previous %s", second.LocalAddr, first.LocalAddr)
	}
	rx.RemoveMapping(second.ID)
}
