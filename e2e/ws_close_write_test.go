package e2e

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"natproxy/internal/client"
	"natproxy/internal/receiver"
	"natproxy/internal/wire"
)

// TestWebSocketTunnelTargetCloseReleasesActiveConns guards against a leak in
// the WebSocket transport's half-close handling.
//
// On a normal TCP/TLS data connection, closeWrite() calls CloseWrite() and the
// peer sees EOF when one direction is done. wsConn used to have no CloseWrite,
// so closeWrite() was a no-op: when the intranet target closed its side (e.g.
// Node-RED's idle keep-alive timeout), the receiver's stream task never got
// EOF, stayed in wire::pipe forever, and active_conns never went back down.
// After enough such connections the browser's per-host connection pool fills
// up (6 HTTP + 1 WebSocket = 7) and the page stops loading.
func TestWebSocketTunnelTargetCloseReleasesActiveConns(t *testing.T) {
	e := newEnv(t)

	// Upstream that closes the connection after the response, like a Node HTTP
	// server after its keep-alive timeout.
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "close")
		_, _ = io.WriteString(w, "bye:"+r.URL.Path)
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	host, portStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portStr)

	key := e.createKey("wshalfclose", svcSpec{Name: "wshalfclose", Protocol: "http", TargetHost: host, TargetPort: port})
	wsURL := "http://" + e.admin + "/tunnel"

	cl := client.New(client.Config{Server: wsURL, Key: key.Token, Dial: wire.DialOptions{Timeout: 2 * time.Second}})
	cctx, ccancel := context.WithCancel(e.ctx)
	defer ccancel()
	go func() { _ = cl.Run(cctx) }()
	e.waitOnline("wshalfclose", true)

	rx := receiver.New(receiver.Config{Server: wsURL, Token: e.receiverToken, UIListen: ""})
	rctx, rcancel := context.WithCancel(e.ctx)
	defer rcancel()
	go func() { _ = rx.Run(rctx) }()
	wc, wcancel := context.WithTimeout(rctx, 5*time.Second)
	defer wcancel()
	if err := rx.WaitConnected(wc); err != nil {
		t.Fatalf("receiver via websocket: %v", err)
	}
	mi, err := rx.AddMapping(context.Background(), "wshalfclose", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	httpc := &http.Client{Timeout: 5 * time.Second}
	resp, err := httpc.Get("http://" + mi.LocalAddr + "/x")
	if err != nil {
		t.Fatalf("GET via websocket tunnel: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	waitFor(t, 5*time.Second, "active conns back to 0 after target closes", func() bool {
		return rx.MappingList()[0].ActiveConns == 0
	})
}
