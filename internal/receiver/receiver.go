// Package receiver implements the natproxy receiver: a local-side program
// that logs in to the server with the admin token, lists the available
// proxy services and exposes any of them as a local TCP/HTTP endpoint.
package receiver

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"natproxy/internal/wire"
)

// Config configures a Receiver.
type Config struct {
	Server      string // host:port of the server control listener
	Token       string // receiver token (server <data-dir>/receiver-token, not the admin token)
	UIListen    string // local web console, e.g. "127.0.0.1:8686"; "" disables it
	Dial        wire.DialOptions
	InitialMaps []string // "service=localAddr", applied once connected
}

// MappingInfo describes one local mapping.
type MappingInfo struct {
	ID          string    `json:"id"`
	Service     string    `json:"service"`
	LocalAddr   string    `json:"local_addr"`
	CreatedAt   time.Time `json:"created_at"`
	ActiveConns int64     `json:"active_conns"`
	TotalConns  uint64    `json:"total_conns"`
}

type mapping struct {
	id        string
	service   string
	localAddr string
	ln        net.Listener
	createdAt time.Time
	active    atomic.Int64
	total     atomic.Uint64
	conns     sync.Map // net.Conn -> struct{}
}

func (m *mapping) info() MappingInfo {
	return MappingInfo{
		ID: m.id, Service: m.service, LocalAddr: m.localAddr, CreatedAt: m.createdAt,
		ActiveConns: m.active.Load(), TotalConns: m.total.Load(),
	}
}

var errNotConnected = errors.New("未连接服务端")

// Receiver is the local-side agent.
type Receiver struct {
	cfg Config
	log *log.Logger

	mu          sync.Mutex
	conn        *wire.Conn
	connected   bool
	lastErr     string
	pending     map[string]chan *wire.Message
	mappings    map[string]*mapping
	lastLocal   map[string]string // service -> last local addr (port reuse)
	mappingOnce sync.Once
}

// New creates a Receiver.
func New(cfg Config) *Receiver {
	if cfg.Dial.Timeout <= 0 {
		cfg.Dial.Timeout = 10 * time.Second
	}
	return &Receiver{
		cfg:       cfg,
		log:       log.New(os.Stderr, "[receiver] ", log.LstdFlags),
		pending:   make(map[string]chan *wire.Message),
		mappings:  make(map[string]*mapping),
		lastLocal: make(map[string]string),
	}
}

// Run starts the control loop, the optional local web console, and blocks
// until ctx is cancelled.
func (r *Receiver) Run(ctx context.Context) error {
	uiErr := make(chan error, 1)
	if r.cfg.UIListen != "" {
		go func() { uiErr <- r.serveUI(ctx) }()
	}
	go r.controlLoop(ctx)
	if len(r.cfg.InitialMaps) > 0 {
		go r.applyInitialMaps(ctx)
	}
	select {
	case <-ctx.Done():
		r.closeAllMappings()
		return nil
	case err := <-uiErr:
		r.closeAllMappings()
		return err
	}
}

func (r *Receiver) applyInitialMaps(ctx context.Context) {
	t := time.NewTicker(200 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if !r.isConnected() {
				continue
			}
			for _, spec := range r.cfg.InitialMaps {
				svc, addr := spec, "127.0.0.1:0"
				if i := strings.Index(spec, "="); i >= 0 {
					svc, addr = spec[:i], spec[i+1:]
				}
				mi, err := r.AddMapping(ctx, svc, addr)
				if err != nil {
					r.log.Printf("初始映射 %s 失败: %v", spec, err)
				} else {
					r.log.Printf("初始映射已建立: %s -> %s", mi.Service, mi.LocalAddr)
				}
			}
			return
		}
	}
}

func (r *Receiver) isConnected() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.connected
}

// WaitConnected blocks until the receiver has authenticated with the server
// or ctx is done.
func (r *Receiver) WaitConnected(ctx context.Context) error {
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for {
		if r.isConnected() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

// --- control connection ----------------------------------------------------

func (r *Receiver) controlLoop(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := r.runConn(ctx)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > 30*time.Second {
			backoff = time.Second
		}
		r.log.Printf("与服务端的连接断开: %v（%s 后重连）", err, backoff)
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			return
		}
		backoff *= 2
		if backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
	}
}

func (r *Receiver) runConn(ctx context.Context) error {
	nc, err := wire.DialServer(r.cfg.Server, r.cfg.Dial)
	if err != nil {
		return fmt.Errorf("连接服务端: %w", err)
	}
	conn := wire.NewConn(nc)

	if err := conn.WriteMessage(&wire.Message{
		Type: "auth", Role: "receiver", Token: r.cfg.Token, ClientVersion: wire.Version,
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

	r.setConn(conn)
	defer r.clearConn(conn)
	r.log.Printf("已连接服务端 %s，认证为接收端", r.cfg.Server)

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
			if m.Req == "" {
				// Unsolicited push from the server after a service changed.
				r.handleServicesPush(m.Services)
			} else {
				r.dispatch(m.Req, m)
			}
		case "open_ok", "open_err":
			r.dispatch(m.Req, m)
		case "stream_err":
			r.log.Printf("流错误: %s: %s", m.Stream, m.Error)
		}
	}
}

func (r *Receiver) setConn(c *wire.Conn) {
	r.mu.Lock()
	r.conn = c
	r.connected = true
	r.lastErr = ""
	r.mu.Unlock()
}

func (r *Receiver) clearConn(c *wire.Conn) {
	r.mu.Lock()
	if r.conn == c {
		r.conn = nil
		r.connected = false
	}
	pending := r.pending
	r.pending = make(map[string]chan *wire.Message)
	r.mu.Unlock()
	for _, ch := range pending {
		select {
		case ch <- nil:
		default:
		}
	}
	_ = c.Close()
}

func (r *Receiver) dispatch(req string, m *wire.Message) {
	r.mu.Lock()
	ch := r.pending[req]
	r.mu.Unlock()
	if ch != nil {
		select {
		case ch <- m:
		default:
		}
	}
}

// handleServicesPush reacts to an unsolicited service-list update from the
// server. Services that were disabled or deleted are gone from the list, so
// their local mappings must stop immediately.
func (r *Receiver) handleServicesPush(svcs []wire.ServiceInfo) {
	allowed := make(map[string]bool, len(svcs))
	for _, sv := range svcs {
		allowed[sv.Name] = true
	}
	r.mu.Lock()
	var ids []string
	for id, m := range r.mappings {
		if !allowed[m.service] {
			ids = append(ids, id)
		}
	}
	r.mu.Unlock()
	for _, id := range ids {
		r.RemoveMapping(id)
	}
}

// request sends a control message and waits for the reply with the same Req.
func (r *Receiver) request(ctx context.Context, m *wire.Message) (*wire.Message, error) {
	if m.Req == "" {
		m.Req = wire.RandomID("rq_")
	}
	ch := make(chan *wire.Message, 1)
	r.mu.Lock()
	conn := r.conn
	if conn == nil {
		r.mu.Unlock()
		return nil, errNotConnected
	}
	r.pending[m.Req] = ch
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.pending, m.Req)
		r.mu.Unlock()
	}()

	if err := conn.WriteMessage(m); err != nil {
		return nil, err
	}
	select {
	case resp := <-ch:
		if resp == nil {
			return nil, errors.New("与服务端的连接已断开")
		}
		return resp, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Services asks the server for the current service list.
func (r *Receiver) Services(ctx context.Context) ([]wire.ServiceInfo, error) {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	resp, err := r.request(cctx, &wire.Message{Type: "list"})
	if err != nil {
		return nil, err
	}
	if resp.Type != "services" {
		return nil, fmt.Errorf("意外响应: %s %s", resp.Type, resp.Error)
	}
	return resp.Services, nil
}

// --- local mappings --------------------------------------------------------

// AddMapping opens a local TCP listener for a service. local may be
// "127.0.0.1:0" (random free port) or "" (same). It returns the actual
// address.
func (r *Receiver) AddMapping(ctx context.Context, service, local string) (MappingInfo, error) {
	service = strings.TrimSpace(service)
	if service == "" {
		return MappingInfo{}, errors.New("service 不能为空")
	}
	if local == "" {
		local = "127.0.0.1:0"
	}
	// “127.0.0.1:0” means let the OS pick a free port. Try the address this
	// service used last time first so re-mapping keeps the same local port.
	candidates := []string{local}
	if local == "127.0.0.1:0" {
		r.mu.Lock()
		prev := r.lastLocal[service]
		r.mu.Unlock()
		if prev != "" {
			candidates = []string{prev, local}
		}
	}
	var ln net.Listener
	var err error
	for i, cand := range candidates {
		ln, err = net.Listen("tcp", cand)
		if err == nil {
			break
		}
		if i == len(candidates)-1 {
			return MappingInfo{}, fmt.Errorf("本地端口监听失败: %w", err)
		}
	}
	m := &mapping{
		id:        wire.RandomID("m_"),
		service:   service,
		localAddr: ln.Addr().String(),
		ln:        ln,
		createdAt: time.Now(),
	}
	r.mu.Lock()
	r.mappings[m.id] = m
	r.lastLocal[service] = m.localAddr
	r.mu.Unlock()
	go r.acceptLoop(m)
	return m.info(), nil
}

// RemoveMapping stops a mapping and closes its listener and active conns.
func (r *Receiver) RemoveMapping(id string) bool {
	r.mu.Lock()
	m := r.mappings[id]
	if m != nil {
		delete(r.mappings, id)
	}
	r.mu.Unlock()
	if m == nil {
		return false
	}
	_ = m.ln.Close()
	m.conns.Range(func(k, _ any) bool {
		if c, ok := k.(net.Conn); ok {
			_ = c.Close()
		}
		return true
	})
	return true
}

// MappingList returns the current mappings sorted by creation time.
func (r *Receiver) MappingList() []MappingInfo {
	r.mu.Lock()
	out := make([]MappingInfo, 0, len(r.mappings))
	for _, m := range r.mappings {
		out = append(out, m.info())
	}
	r.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (r *Receiver) closeAllMappings() {
	r.mu.Lock()
	ids := make([]string, 0, len(r.mappings))
	for id := range r.mappings {
		ids = append(ids, id)
	}
	r.mu.Unlock()
	for _, id := range ids {
		r.RemoveMapping(id)
	}
}

func (r *Receiver) acceptLoop(m *mapping) {
	for {
		c, err := m.ln.Accept()
		if err != nil {
			return
		}
		m.total.Add(1)
		go r.handleLocal(m, c)
	}
}

func (r *Receiver) handleLocal(m *mapping, c net.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	resp, err := r.request(ctx, &wire.Message{Type: "open", Service: m.service})
	cancel()
	if err != nil {
		r.log.Printf("open %s 失败: %v", m.service, err)
		_ = c.Close()
		return
	}
	if resp.Type != "open_ok" {
		r.log.Printf("open %s 被拒绝: %s", m.service, resp.Error)
		_ = c.Close()
		return
	}

	dc, err := wire.DialServer(r.cfg.Server, r.cfg.Dial)
	if err != nil {
		r.log.Printf("数据连接失败: %v", err)
		_ = c.Close()
		return
	}
	wc := wire.NewConn(dc)
	if err := wc.WriteMessage(&wire.Message{
		Type: "auth", Role: "data", Side: "receiver", Stream: resp.Stream, Ticket: resp.Ticket,
	}); err != nil {
		_ = dc.Close()
		_ = c.Close()
		return
	}

	m.active.Add(1)
	m.conns.Store(c, struct{}{})
	defer func() {
		m.active.Add(-1)
		m.conns.Delete(c)
	}()
	wire.Pipe(wc.C, wc.R, c, c)
}
