package e2e

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"natproxy/internal/client"
	"natproxy/internal/receiver"
	"natproxy/internal/server"
	"natproxy/internal/wire"
)

type svcSpec struct {
	Name       string `json:"name"`
	Protocol   string `json:"protocol"`
	TargetHost string `json:"target_host"`
	TargetPort int    `json:"target_port"`
	Note       string `json:"note,omitempty"`
}

type svcInfo struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Protocol   string `json:"protocol"`
	TargetHost string `json:"target_host"`
	TargetPort int    `json:"target_port"`
	Note       string `json:"note,omitempty"`
	Target     string `json:"target,omitempty"`
	Online     bool   `json:"online"`
	KeyID      string `json:"key_id,omitempty"`
	KeyName    string `json:"key_name,omitempty"`
}

type keyInfo struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Token     string    `json:"token"`
	OwnerID   string    `json:"owner_id,omitempty"`
	OwnerName string    `json:"owner_name,omitempty"`
	Enabled   bool      `json:"enabled"`
	Online    bool      `json:"online"`
	Services  []svcInfo `json:"services"`
}

type env struct {
	t             *testing.T
	ctx           context.Context
	cancel        context.CancelFunc
	control       string
	admin         string
	adminToken    string
	receiverToken string
	dataDir       string
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func waitFor(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", desc)
}

func newEnv(t *testing.T) *env {
	t.Helper()
	control := freeAddr(t)
	admin := freeAddr(t)
	token := "adm_e2e_token"
	receiverToken := "npr_e2e_token"
	dataDir := t.TempDir()
	srv, err := server.New(server.Config{
		Listen:            control,
		AdminListen:       admin,
		AdminToken:        token,
		ReceiverToken:     receiverToken,
		DataDir:           dataDir,
		InsecurePlaintext: true, // these tests exercise the protocol over loopback HTTP
		PingInterval:      200 * time.Millisecond,
		ClientTimeout:     5 * time.Second,
		DialTimeout:       5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Run(ctx) }()

	e := &env{t: t, ctx: ctx, cancel: cancel, control: control, admin: admin, adminToken: token, receiverToken: receiverToken, dataDir: dataDir}
	waitFor(t, 5*time.Second, "admin health", func() bool {
		resp, err := http.Get("http://" + admin + "/api/health")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == 200
	})
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
		// relay goroutines may still be finishing their final traffic-counter write
		time.Sleep(50 * time.Millisecond)
	})
	return e
}

func (e *env) api(method, path, token string, body any) (int, []byte) {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			e.t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://"+e.admin+path, rd)
	if err != nil {
		e.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("X-Admin-Token", token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// createKey creates a key (one credential) with zero or more services.
func (e *env) createKey(name string, services ...svcSpec) keyInfo {
	e.t.Helper()
	body := map[string]any{"name": name}
	if len(services) > 0 {
		body["services"] = services
	}
	status, b := e.api("POST", "/api/keys", e.adminToken, body)
	if status != http.StatusCreated {
		e.t.Fatalf("createKey %s: status=%d body=%s", name, status, b)
	}
	var r struct {
		Key keyInfo `json:"key"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		e.t.Fatal(err)
	}
	return r.Key
}

func (e *env) addService(keyID string, spec svcSpec) svcInfo {
	e.t.Helper()
	status, b := e.api("POST", "/api/keys/"+keyID+"/services", e.adminToken, spec)
	if status != http.StatusCreated {
		e.t.Fatalf("addService: %d %s", status, b)
	}
	var r struct {
		Service svcInfo `json:"service"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		e.t.Fatal(err)
	}
	return r.Service
}

func (e *env) listKeys() []keyInfo {
	e.t.Helper()
	status, b := e.api("GET", "/api/keys", e.adminToken, nil)
	if status != 200 {
		e.t.Fatalf("listKeys: %d %s", status, b)
	}
	var r struct {
		Keys []keyInfo `json:"keys"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		e.t.Fatal(err)
	}
	return r.Keys
}

func (e *env) waitOnline(name string, online bool) {
	e.t.Helper()
	waitFor(e.t, 5*time.Second, name+" online="+strconv.FormatBool(online), func() bool {
		for _, k := range e.listKeys() {
			if k.Name == name {
				return k.Online == online
			}
		}
		return false
	})
}

func startClient(e *env, token string) (context.CancelFunc, <-chan struct{}) {
	cl := client.New(client.Config{
		Server: e.control, Key: token,
		Dial: wire.DialOptions{Timeout: 2 * time.Second},
	})
	ctx, cancel := context.WithCancel(e.ctx)
	done := make(chan struct{})
	go func() { defer close(done); _ = cl.Run(ctx) }()
	return cancel, done
}

func startReceiver(e *env) (*receiver.Receiver, context.CancelFunc) {
	rx := receiver.New(receiver.Config{Server: e.control, Token: e.receiverToken, UIListen: ""})
	ctx, cancel := context.WithCancel(e.ctx)
	go func() { _ = rx.Run(ctx) }()
	wc, wcancel := context.WithTimeout(ctx, 5*time.Second)
	defer wcancel()
	if err := rx.WaitConnected(wc); err != nil {
		e.t.Fatalf("receiver WaitConnected: %v", err)
	}
	return rx, cancel
}

func TestEndToEndHTTPAndTCP(t *testing.T) {
	e := newEnv(t)

	// --- intranet HTTP upstream ---
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello-from-intranet:"+r.URL.Path)
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	host, portStr, _ := net.SplitHostPort(u.Host)
	httpPort, _ := strconv.Atoi(portStr)

	// --- intranet TCP echo upstream ---
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	eh, epStr, _ := net.SplitHostPort(echoLn.Addr().String())
	echoPort, _ := strconv.Atoi(epStr)

	// --- 一个 key 挂两个服务：http + tcp（需求的场景）---
	key := e.createKey("multi",
		svcSpec{Name: "web", Protocol: "http", TargetHost: host, TargetPort: httpPort},
		svcSpec{Name: "ssh", Protocol: "tcp", TargetHost: eh, TargetPort: echoPort},
	)
	if len(key.Services) != 2 {
		t.Fatalf("createKey with 2 services: got %+v", key.Services)
	}

	cancelClient, _ := startClient(e, key.Token)
	e.waitOnline("multi", true)
	defer cancelClient()

	rx, cancelRx := startReceiver(e)
	defer cancelRx()

	svcs, err := rx.Services(context.Background())
	if err != nil {
		t.Fatalf("Services: %v", err)
	}
	if len(svcs) != 2 {
		t.Fatalf("expected 2 services, got %+v", svcs)
	}
	for _, s := range svcs {
		if s.KeyName != "multi" || !s.Online {
			t.Fatalf("service %+v should belong to key multi and be online", s)
		}
	}

	// --- HTTP via local mapping ---
	mi, err := rx.AddMapping(context.Background(), "web", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("AddMapping web: %v", err)
	}
	httpc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := httpc.Get("http://" + mi.LocalAddr + "/e2e")
	if err != nil {
		t.Fatalf("GET via tunnel: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if got := string(body); got != "hello-from-intranet:/e2e" {
		t.Fatalf("unexpected body: %q", got)
	}

	// --- TCP via local mapping (ssh style) ---
	mi2, err := rx.AddMapping(context.Background(), "ssh", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("AddMapping ssh: %v", err)
	}
	conn, err := net.DialTimeout("tcp", mi2.LocalAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial local tcp mapping: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, "ping-123\n"); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if line != "ping-123\n" {
		t.Fatalf("echo = %q", line)
	}
	_ = conn.Close()

	// --- traffic counters should move ---
	waitFor(t, 5*time.Second, "bytes_up > 0", func() bool {
		_, b := e.api("GET", "/api/overview", e.adminToken, nil)
		var ov struct {
			BytesUp   uint64 `json:"bytes_up"`
			BytesDown uint64 `json:"bytes_down"`
		}
		_ = json.Unmarshal(b, &ov)
		return ov.BytesUp > 0 && ov.BytesDown > 0
	})

	// --- remove mapping stops the listener ---
	if !rx.RemoveMapping(mi.ID) {
		t.Fatal("RemoveMapping returned false")
	}
	if _, err := httpc.Get("http://" + mi.LocalAddr + "/e2e"); err == nil {
		t.Fatal("expected GET to fail after RemoveMapping")
	}
}

func TestAdminAuthAndValidation(t *testing.T) {
	e := newEnv(t)

	// admin page HTML is served without auth (it asks for the token in the UI)
	resp, err := http.Get("http://" + e.admin + "/")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(page), "NAT Proxy 管理后台") {
		t.Fatalf("admin page missing expected title")
	}

	// no token -> 401
	if status, _ := e.api("GET", "/api/keys", "", nil); status != http.StatusUnauthorized {
		t.Fatalf("no token: want 401 got %d", status)
	}
	// wrong token -> 401
	if status, _ := e.api("GET", "/api/keys", "wrong", nil); status != http.StatusUnauthorized {
		t.Fatalf("wrong token: want 401 got %d", status)
	}
	// bad protocol in a service -> 400 and the whole key is rolled back
	status, b := e.api("POST", "/api/keys", e.adminToken, map[string]any{
		"name":     "bad",
		"services": []map[string]any{{"name": "bad-svc", "protocol": "udp", "target_host": "127.0.0.1", "target_port": 80}},
	})
	if status != http.StatusBadRequest {
		t.Fatalf("bad protocol: want 400 got %d %s", status, b)
	}
	if len(e.listKeys()) != 0 {
		t.Fatalf("key should have been rolled back: %+v", e.listKeys())
	}

	// valid create: one key with one service
	k := e.createKey("dup", svcSpec{Name: "dup-svc", Protocol: "tcp", TargetHost: "127.0.0.1", TargetPort: 22})
	// duplicate key name -> 400
	status, _ = e.api("POST", "/api/keys", e.adminToken, map[string]any{"name": "dup"})
	if status != http.StatusBadRequest {
		t.Fatalf("duplicate key name: want 400 got %d", status)
	}
	// add another service to the SAME key
	s2 := e.addService(k.ID, svcSpec{Name: "dup-http", Protocol: "http", TargetHost: "127.0.0.1", TargetPort: 8080})
	if s2.Name != "dup-http" {
		t.Fatalf("addService returned %+v", s2)
	}
	// duplicate service name -> 400
	status, _ = e.api("POST", "/api/keys/"+k.ID+"/services", e.adminToken, svcSpec{Name: "dup-http", Protocol: "tcp", TargetHost: "127.0.0.1", TargetPort: 1})
	if status != http.StatusBadRequest {
		t.Fatalf("duplicate service name: want 400 got %d", status)
	}
	// the key now has two services
	keys := e.listKeys()
	if len(keys) != 1 || len(keys[0].Services) != 2 {
		t.Fatalf("want 1 key with 2 services, got %+v", keys)
	}
	// edit a service via PATCH
	status, b = e.api("PATCH", "/api/keys/"+k.ID+"/services/"+s2.ID, e.adminToken, map[string]any{"target_port": 8081})
	if status != 200 {
		t.Fatalf("patch service: %d %s", status, b)
	}
	// delete a service
	status, _ = e.api("DELETE", "/api/keys/"+k.ID+"/services/"+s2.ID, e.adminToken, nil)
	if status != http.StatusNoContent {
		t.Fatalf("delete service: want 204 got %d", status)
	}
	if got := e.listKeys()[0].Services; len(got) != 1 {
		t.Fatalf("want 1 service after delete, got %+v", got)
	}
	// rotate changes the token
	status, b = e.api("POST", "/api/keys/"+k.ID+"/rotate", e.adminToken, nil)
	if status != 200 {
		t.Fatalf("rotate: %d %s", status, b)
	}
	var rr struct {
		Key keyInfo `json:"key"`
	}
	_ = json.Unmarshal(b, &rr)
	if rr.Key.Token == k.Token || !strings.HasPrefix(rr.Key.Token, "npk_") {
		t.Fatalf("rotate token unchanged: %s", rr.Key.Token)
	}
	// overview shows counts
	status, b = e.api("GET", "/api/overview", e.adminToken, nil)
	if status != 200 || !strings.Contains(string(b), "keys_total") {
		t.Fatalf("overview: %d %s", status, b)
	}
}

func TestOpenUnknownService(t *testing.T) {
	e := newEnv(t)
	rx, cancel := startReceiver(e)
	defer cancel()

	svcs, err := rx.Services(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(svcs) != 0 {
		t.Fatalf("want no services, got %v", svcs)
	}
	if _, err := rx.AddMapping(context.Background(), "nope", "127.0.0.1:0"); err != nil {
		t.Fatalf("AddMapping (listener only) should succeed: %v", err)
	}
}

func TestWebSocketTunnelTransport(t *testing.T) {
	e := newEnv(t)

	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello-over-websocket")
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	host, portStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portStr)

	key := e.createKey("wsweb", svcSpec{Name: "wsweb", Protocol: "http", TargetHost: host, TargetPort: port})
	wsURL := "http://" + e.admin + "/tunnel"

	cl := client.New(client.Config{Server: wsURL, Key: key.Token, Dial: wire.DialOptions{Timeout: 2 * time.Second}})
	cctx, ccancel := context.WithCancel(e.ctx)
	defer ccancel()
	go func() { _ = cl.Run(cctx) }()
	e.waitOnline("wsweb", true)

	rx := receiver.New(receiver.Config{Server: wsURL, Token: e.receiverToken, UIListen: ""})
	rctx, rcancel := context.WithCancel(e.ctx)
	defer rcancel()
	go func() { _ = rx.Run(rctx) }()
	wc, wcancel := context.WithTimeout(rctx, 5*time.Second)
	defer wcancel()
	if err := rx.WaitConnected(wc); err != nil {
		t.Fatalf("receiver via websocket: %v", err)
	}
	mi, err := rx.AddMapping(context.Background(), "wsweb", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := httpc.Get("http://" + mi.LocalAddr + "/")
	if err != nil {
		t.Fatalf("GET over websocket tunnel: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "hello-over-websocket" {
		t.Fatalf("body = %q", body)
	}

	// A plain HTTP request to /tunnel (no Upgrade) must be rejected, not hang.
	resp2, err := httpc.Get("http://" + e.admin + "/tunnel")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("plain GET /tunnel: got %d want 400", resp2.StatusCode)
	}
}

func TestReceiverTokenSeparatedFromAdminToken(t *testing.T) {
	e := newEnv(t)

	// The admin token is NOT accepted for the receiver role any more.
	nc, err := wire.Dial(e.control, wire.DialOptions{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	conn := wire.NewConn(nc)
	if err := conn.WriteMessage(&wire.Message{Type: "auth", Role: "receiver", Token: e.adminToken}); err != nil {
		t.Fatal(err)
	}
	m, err := conn.ReadMessage()
	if err != nil || m.Type != "auth_err" {
		t.Fatalf("admin token as receiver: got %v %v, want auth_err", m, err)
	}
	_ = nc.Close()

	// The receiver token cannot use the admin API.
	if status, _ := e.api("GET", "/api/keys", e.receiverToken, nil); status != http.StatusUnauthorized {
		t.Fatalf("receiver token on admin API: want 401 got %d", status)
	}

	// The receiver token does authenticate the receiver role.
	nc2, err := wire.Dial(e.control, wire.DialOptions{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	conn2 := wire.NewConn(nc2)
	if err := conn2.WriteMessage(&wire.Message{Type: "auth", Role: "receiver", Token: e.receiverToken}); err != nil {
		t.Fatal(err)
	}
	if m, err := conn2.ReadMessage(); err != nil || m.Type != "auth_ok" {
		t.Fatalf("receiver token: got %v %v, want auth_ok", m, err)
	}
	_ = nc2.Close()
}

func TestAdminAPITokenQueryParamRejected(t *testing.T) {
	e := newEnv(t)
	resp, err := http.Get("http://" + e.admin + "/api/keys?token=" + url.QueryEscape(e.adminToken))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("token in query string: got %d want 401", resp.StatusCode)
	}
}

func TestTLSIsOnByDefault(t *testing.T) {
	control := freeAddr(t)
	admin := freeAddr(t)
	dir := t.TempDir()
	srv, err := server.New(server.Config{
		Listen: control, AdminListen: admin,
		AdminToken: "adm_tls_test", ReceiverToken: "npr_tls_test",
		DataDir: dir, PingInterval: 200 * time.Millisecond,
		ClientTimeout: 5 * time.Second, DialTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Run(ctx) }()
	waitFor(t, 5*time.Second, "admin health", func() bool {
		resp, err := http.Get("http://" + admin + "/api/health")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == 200
	})

	certPath := filepath.Join(dir, wire.SelfSignedCertFile)
	if _, err := os.Stat(certPath); err != nil {
		t.Fatalf("self-signed cert was not generated: %v", err)
	}
	// With the generated cert as CA the TLS control port works.
	nc, err := wire.Dial(control, wire.DialOptions{Timeout: 2 * time.Second, TLS: true, TLSCAFile: certPath})
	if err != nil {
		t.Fatalf("TLS dial with generated CA: %v", err)
	}
	conn := wire.NewConn(nc)
	if err := conn.WriteMessage(&wire.Message{Type: "auth", Role: "client", Token: "wrong"}); err != nil {
		t.Fatal(err)
	}
	if m, err := conn.ReadMessage(); err != nil || m.Type != "auth_err" {
		t.Fatalf("TLS control port: got %v %v, want auth_err", m, err)
	}
	_ = nc.Close()

	// Without trusting the generated CA, certificate verification must fail.
	if nc2, err := wire.Dial(control, wire.DialOptions{Timeout: 2 * time.Second, TLS: true}); err == nil {
		_ = nc2.Close()
		t.Fatal("TLS dial without CA unexpectedly succeeded")
	}
	// A plaintext client must not get a protocol reply from the TLS listener.
	pc, err := wire.Dial(control, wire.DialOptions{Timeout: 2 * time.Second})
	if err == nil {
		_ = pc.SetDeadline(time.Now().Add(2 * time.Second))
		_ = wire.NewConn(pc).WriteMessage(&wire.Message{Type: "auth", Role: "client", Token: "wrong"})
		if _, err := wire.NewConn(pc).ReadMessage(); err == nil {
			t.Fatal("plaintext client got a reply from the TLS control port")
		}
		_ = pc.Close()
	}
}

func TestReceiverUIGuard(t *testing.T) {
	e := newEnv(t)
	ui := freeAddr(t)
	rx := receiver.New(receiver.Config{Server: e.control, Token: e.receiverToken, UIListen: ui})
	ctx, cancel := context.WithCancel(e.ctx)
	defer cancel()
	go func() { _ = rx.Run(ctx) }()
	waitFor(t, 5*time.Second, "receiver UI up", func() bool {
		resp, err := http.Get("http://" + ui + "/api/state")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == 200
	})

	// DNS-rebinding style Host is rejected.
	req, _ := http.NewRequest("GET", "http://"+ui+"/api/state", nil)
	req.Host = "evil.example"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad Host: got %d want 403", resp.StatusCode)
	}

	// Cross-origin JSON POST is rejected.
	req2, _ := http.NewRequest("POST", "http://"+ui+"/api/mappings", strings.NewReader(`{"service":"x","local":"0.0.0.0:0"}`))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("Origin", "http://evil.example")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin POST: got %d want 403", resp2.StatusCode)
	}

	// A cross-site form can only send text/plain; that must be rejected too.
	req3, _ := http.NewRequest("POST", "http://"+ui+"/api/mappings", strings.NewReader(`{"service":"x","local":"0.0.0.0:0"}`))
	req3.Header.Set("Content-Type", "text/plain")
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain POST: got %d want 415", resp3.StatusCode)
	}

	// Same-origin JSON still works.
	req4, _ := http.NewRequest("POST", "http://"+ui+"/api/mappings", strings.NewReader(`{"service":"x","local":"127.0.0.1:0"}`))
	req4.Header.Set("Content-Type", "application/json")
	req4.Header.Set("Origin", "http://"+ui)
	resp4, err := http.DefaultClient.Do(req4)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp4.Body.Close()
	if resp4.StatusCode != http.StatusCreated {
		t.Fatalf("same-origin JSON POST: got %d want 201", resp4.StatusCode)
	}
}
