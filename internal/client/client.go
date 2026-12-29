// Package client implements the natproxy client agent: it connects out to
// the server with a key and, whenever the server says "dial this target",
// opens a TCP connection to the intranet service and relays bytes for it.
package client

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"time"

	"natproxy/internal/wire"
)

// Config configures a Client.
type Config struct {
	Server string           // host:port of the server control listener
	Key    string           // the npk_... key created in the admin UI
	Dial   wire.DialOptions // timeout / TLS options
}

// Client is the intranet-side agent.
type Client struct {
	cfg Config
	log *log.Logger
}

// New creates a Client.
func New(cfg Config) *Client {
	if cfg.Dial.Timeout <= 0 {
		cfg.Dial.Timeout = 10 * time.Second
	}
	return &Client{cfg: cfg, log: log.New(os.Stderr, "[client] ", log.LstdFlags)}
}

// Run keeps the client connected forever, reconnecting with backoff on any
// error. It returns when ctx is cancelled.
func (c *Client) Run(ctx context.Context) error {
	backoff := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := c.runOnce(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if time.Since(start) > 30*time.Second {
			backoff = time.Second
		}
		c.log.Printf("连接断开: %v（%s 后重连）", err, backoff)
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			return nil
		}
		backoff *= 2
		if backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
	}
	return nil
}

func (c *Client) runOnce(ctx context.Context) error {
	nc, err := wire.DialServer(c.cfg.Server, c.cfg.Dial)
	if err != nil {
		return fmt.Errorf("连接服务端: %w", err)
	}
	conn := wire.NewConn(nc)

	stopWatch := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = nc.Close()
		case <-stopWatch:
		}
	}()
	defer close(stopWatch)

	if err := conn.WriteMessage(&wire.Message{
		Type: "auth", Role: "client", Token: c.cfg.Key, ClientVersion: wire.Version,
	}); err != nil {
		_ = nc.Close()
		return err
	}
	_ = nc.SetReadDeadline(time.Now().Add(15 * time.Second))
	resp, err := conn.ReadMessage()
	if err != nil {
		_ = nc.Close()
		return fmt.Errorf("等待认证响应: %w", err)
	}
	_ = nc.SetReadDeadline(time.Time{})
	if resp.Type == "auth_err" {
		_ = nc.Close()
		return fmt.Errorf("认证失败: %s", resp.Error)
	}
	if resp.Type != "auth_ok" {
		_ = nc.Close()
		return fmt.Errorf("未知响应: %s", resp.Type)
	}
	c.log.Printf("已连接 %s：密钥 %s，共 %d 个服务", c.cfg.Server, resp.KeyID, len(resp.Services))
	for _, sv := range resp.Services {
		c.log.Printf("  - %s (%s) -> %s", sv.Name, sv.Protocol, sv.Target)
	}

	for {
		_ = nc.SetReadDeadline(time.Now().Add(90 * time.Second))
		m, err := conn.ReadMessage()
		if err != nil {
			_ = nc.Close()
			return err
		}
		switch m.Type {
		case "ping":
			_ = conn.WriteMessage(&wire.Message{Type: "pong", TS: m.TS})
		case "services":
			c.log.Printf("服务列表已更新：共 %d 个服务", len(m.Services))
		case "dial":
			go c.handleDial(conn, m)
		}
	}
}

// handleDial opens the intranet target and a data connection to the server,
// then relays between them.
func (c *Client) handleDial(ctl *wire.Conn, m *wire.Message) {
	fail := func(msg string) {
		_ = ctl.WriteMessage(&wire.Message{Type: "dial_result", Stream: m.Stream, OK: wire.Bool(false), Error: msg})
	}

	d := net.Dialer{Timeout: 10 * time.Second}
	tc, err := d.Dial("tcp", m.Target)
	if err != nil {
		fail(err.Error())
		return
	}

	dc, err := wire.DialServer(c.cfg.Server, c.cfg.Dial)
	if err != nil {
		_ = tc.Close()
		fail(err.Error())
		return
	}
	wc := wire.NewConn(dc)
	if err := wc.WriteMessage(&wire.Message{
		Type: "auth", Role: "data", Side: "client", Stream: m.Stream, Ticket: m.Ticket,
	}); err != nil {
		_ = dc.Close()
		_ = tc.Close()
		fail(err.Error())
		return
	}
	_ = ctl.WriteMessage(&wire.Message{Type: "dial_result", Stream: m.Stream, OK: wire.Bool(true)})

	wire.Pipe(wc.C, wc.R, tc, tc)
}
