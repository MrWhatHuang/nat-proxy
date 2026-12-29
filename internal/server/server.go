// Package server implements the natproxy relay server: key store, admin
// HTTP API/UI, control protocol for clients and receivers, and the byte
// relay for streams.
package server

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"natproxy/internal/wire"
)

// Config configures a Server.
type Config struct {
	Listen        string // control listener, e.g. ":7000"
	AdminListen   string // admin UI/API listener; default 127.0.0.1:9000
	AdminToken    string // admin login token; if empty one is generated and persisted
	ReceiverToken string // receiver login token; if empty one is generated and persisted
	DataDir       string // directory for keys.json, admin-token, receiver-token, tls-selfsigned.*

	// TLS is on by default. If TLSCert/TLSKey are empty a self-signed
	// certificate is generated in DataDir. InsecurePlaintext turns TLS off
	// and is only for local development.
	TLSCert           string // TLS for the control listener
	TLSKey            string
	InsecurePlaintext bool
	AdminTLSCert      string // optional TLS for the admin listener
	AdminTLSKey       string

	PingInterval  time.Duration // default 20s
	ClientTimeout time.Duration // drop a silent peer after this; default 75s
	DialTimeout   time.Duration // how long a receiver's open waits for a client data conn; default 30s
}

// Server is the relay server.
type Server struct {
	cfg           Config
	store         *Store
	users         *UserStore
	devices       *DeviceStore
	adminToken    string
	receiverToken string
	log           *log.Logger
	started       time.Time

	authMu   sync.RWMutex
	sessions map[string]*session

	mu        sync.Mutex
	clients   map[string]*clientConn   // keyID -> client
	receivers map[string]*receiverConn // receiver id -> receiver
	streams   map[string]*stream

	upBytes   atomic.Uint64
	downBytes atomic.Uint64
}

type clientConn struct {
	keyID       string
	name        string
	deviceID    string
	clientVer   string
	conn        *wire.Conn
	remote      string
	connectedAt time.Time
	lastSeen    atomic.Int64 // unix seconds

	done      chan struct{}
	closeOnce sync.Once
}

func (c *clientConn) close() {
	c.closeOnce.Do(func() {
		close(c.done)
		_ = c.conn.Close()
	})
}

type receiverConn struct {
	id          string
	deviceID    string
	clientVer   string
	conn        *wire.Conn
	remote      string
	connectedAt time.Time

	done      chan struct{}
	closeOnce sync.Once
}

func (c *receiverConn) close() {
	c.closeOnce.Do(func() {
		close(c.done)
		_ = c.conn.Close()
	})
}

type stream struct {
	id        string
	ticket    string
	keyID     string
	service   string
	protocol  string
	target    string
	createdAt time.Time
	recvReq   string
	recv      *receiverConn

	clientData *wire.Conn
	recvData   *wire.Conn
	started    bool
	up         uint64 // atomic
	down       uint64 // atomic
}

// New creates a Server. It loads the key store and, if necessary, creates
// and persists the admin token and receiver token under DataDir. Unless
// InsecurePlaintext is set, the control listener always speaks TLS: given
// TLSCert/TLSKey are used, otherwise a self-signed certificate is generated
// in DataDir.
func New(cfg Config) (*Server, error) {
	if cfg.Listen == "" {
		cfg.Listen = ":7000"
	}
	if cfg.AdminListen == "" {
		cfg.AdminListen = "127.0.0.1:9000"
	}
	if cfg.DataDir == "" {
		cfg.DataDir = "./data"
	}
	if cfg.PingInterval <= 0 {
		cfg.PingInterval = 20 * time.Second
	}
	if cfg.ClientTimeout <= 0 {
		cfg.ClientTimeout = cfg.PingInterval*3 + 15*time.Second
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 30 * time.Second
	}
	if (cfg.TLSCert == "") != (cfg.TLSKey == "") {
		return nil, errors.New("--tls-cert 和 --tls-key 必须同时提供")
	}
	if cfg.TLSCert == "" && !cfg.InsecurePlaintext {
		certFile, keyFile, err := wire.EnsureSelfSignedCert(cfg.DataDir)
		if err != nil {
			return nil, fmt.Errorf("生成自签 TLS 证书: %w", err)
		}
		cfg.TLSCert, cfg.TLSKey = certFile, keyFile
	}
	st, err := NewStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	users, err := NewUserStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	devices, err := NewDeviceStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	// Legacy keys (before multi-tenant) belong to the built-in admin.
	if _, err := st.AssignOwnerlessKeys(adminUserID); err != nil {
		return nil, err
	}
	token := cfg.AdminToken
	// A token reset through the admin UI is persisted to <data>/admin-token
	// and takes precedence over the flag/environment on the next start.
	if b, e := os.ReadFile(filepath.Join(cfg.DataDir, "admin-token")); e == nil {
		if t := strings.TrimSpace(string(b)); t != "" {
			token = t
		}
	}
	if token == "" {
		token, err = loadOrCreateToken(cfg.DataDir, "admin-token", "adm_")
		if err != nil {
			return nil, err
		}
	}
	receiverToken := cfg.ReceiverToken
	if receiverToken == "" {
		receiverToken, err = loadOrCreateToken(cfg.DataDir, "receiver-token", "npr_")
		if err != nil {
			return nil, err
		}
	}
	return &Server{
		cfg:           cfg,
		store:         st,
		users:         users,
		devices:       devices,
		adminToken:    token,
		receiverToken: receiverToken,
		log:           log.New(os.Stderr, "[server] ", log.LstdFlags),
		started:       time.Now(),
		sessions:      make(map[string]*session),
		clients:       make(map[string]*clientConn),
		receivers:     make(map[string]*receiverConn),
		streams:       make(map[string]*stream),
	}, nil
}

func loadOrCreateToken(dataDir, name, prefix string) (string, error) {
	p := filepath.Join(dataDir, name)
	if b, err := os.ReadFile(p); err == nil {
		if t := strings.TrimSpace(string(b)); t != "" {
			return t, nil
		}
	}
	t := wire.RandomToken(prefix)
	if err := os.WriteFile(p, []byte(t+"\n"), 0o600); err != nil {
		return "", err
	}
	return t, nil
}

// ReceiverToken returns the token accepted by the receiver role. It can list
// services and open streams but cannot call the admin API.
func (s *Server) ReceiverToken() string { return s.receiverToken }

// ownerActive reports whether a key's owner account is enabled. Legacy keys
// without an owner are treated as admin-owned.
func (s *Server) ownerActive(ownerID string) bool {
	if ownerID == "" {
		ownerID = adminUserID
	}
	u, ok := s.users.Get(ownerID)
	return ok && u.Enabled
}

// Run starts the control listener, the admin UI/API and blocks until ctx is
// cancelled.
func (s *Server) Run(ctx context.Context) error {
	controlLn, err := s.listenControl()
	if err != nil {
		return fmt.Errorf("listen control: %w", err)
	}
	adminLn, err := s.listenAdmin()
	if err != nil {
		_ = controlLn.Close()
		return fmt.Errorf("listen admin: %w", err)
	}

	s.log.Printf("控制口: %s (TLS: %v)", controlLn.Addr(), s.cfg.TLSCert != "")
	s.log.Printf("管理页面: http://%s", displayAddr(adminLn.Addr()))
	s.log.Printf("凭据不打印到日志：admin token 由 --admin-token/NP_ADMIN_TOKEN 指定，或在管理页设置后写入 %s/admin-token；receiver token 见 %s/receiver-token",
		s.cfg.DataDir, s.cfg.DataDir)

	adminSrv := &http.Server{
		Handler:           s.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	go func() {
		if err := adminSrv.Serve(adminLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Printf("admin serve: %v", err)
		}
	}()
	go s.acceptLoop(controlLn)
	go s.reapLoop(ctx)

	<-ctx.Done()
	s.log.Printf("正在关闭...")
	shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = adminSrv.Shutdown(shutCtx)
	_ = controlLn.Close()
	return nil
}

func displayAddr(a net.Addr) string {
	if a == nil {
		return ""
	}
	s := a.String()
	if strings.HasPrefix(s, "[::]:") {
		return "127.0.0.1" + s[4:]
	}
	if strings.HasPrefix(s, ":") {
		return "127.0.0.1" + s
	}
	return s
}

func (s *Server) listenControl() (net.Listener, error) {
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return nil, err
	}
	if s.cfg.TLSCert != "" || s.cfg.TLSKey != "" {
		if s.cfg.TLSCert == "" || s.cfg.TLSKey == "" {
			_ = ln.Close()
			return nil, errors.New("--tls-cert 和 --tls-key 必须同时提供")
		}
		tc, err := wire.LoadServerTLS(s.cfg.TLSCert, s.cfg.TLSKey)
		if err != nil {
			_ = ln.Close()
			return nil, err
		}
		ln = tls.NewListener(ln, tc)
	}
	return ln, nil
}

func (s *Server) listenAdmin() (net.Listener, error) {
	ln, err := net.Listen("tcp", s.cfg.AdminListen)
	if err != nil {
		return nil, err
	}
	if s.cfg.AdminTLSCert != "" || s.cfg.AdminTLSKey != "" {
		if s.cfg.AdminTLSCert == "" || s.cfg.AdminTLSKey == "" {
			_ = ln.Close()
			return nil, errors.New("--admin-tls-cert 和 --admin-tls-key 必须同时提供")
		}
		tc, err := wire.LoadServerTLS(s.cfg.AdminTLSCert, s.cfg.AdminTLSKey)
		if err != nil {
			_ = ln.Close()
			return nil, err
		}
		ln = tls.NewListener(ln, tc)
	}
	return ln, nil
}

func (s *Server) acceptLoop(ln net.Listener) {
	for {
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(nc)
	}
}

func (s *Server) handleConn(nc net.Conn) {
	c := wire.NewConn(nc)
	_ = nc.SetReadDeadline(time.Now().Add(15 * time.Second))
	m, err := c.ReadMessage()
	if err != nil {
		_ = nc.Close()
		return
	}
	_ = nc.SetReadDeadline(time.Time{})

	if m.Type != "auth" {
		_ = c.WriteMessage(&wire.Message{Type: "auth_err", Error: "expected auth message"})
		_ = nc.Close()
		return
	}
	switch m.Role {
	case "client":
		s.handleClientAuth(c, m)
	case "receiver":
		s.handleReceiverAuth(c, m)
	case "data":
		s.handleDataAuth(c, m)
	case "device":
		s.handleDeviceAuth(c, m)
	default:
		_ = c.WriteMessage(&wire.Message{Type: "auth_err", Error: "unknown role"})
		_ = nc.Close()
	}
}

// --- clients ---------------------------------------------------------------

func (s *Server) handleClientAuth(c *wire.Conn, m *wire.Message) {
	key := s.store.FindByToken(m.Token)
	if key == nil || !s.ownerActive(key.OwnerID) {
		_ = c.WriteMessage(&wire.Message{Type: "auth_err", Error: "invalid or disabled key"})
		_ = c.Close()
		return
	}
	// When the device reports its machine id, the administrator's assignment is
	// authoritative: a device approved as receiver may not connect as client.
	deviceID := m.DeviceID
	if m.MachineID != "" {
		role, status := s.deviceRoleFor(key.ID, m.MachineID)
		switch {
		case status == deviceDenied:
			_ = c.WriteMessage(&wire.Message{Type: "auth_err", Error: "该设备已被管理员拒绝"})
			_ = c.Close()
			return
		case status != deviceApproved:
			_ = c.WriteMessage(&wire.Message{Type: "device_pending", Error: "设备尚未审批"})
			_ = c.Close()
			return
		case role != deviceRoleClient:
			_ = c.WriteMessage(&wire.Message{Type: "auth_err", Error: "该设备被分配为接收端，不能作为发送端上线"})
			_ = c.Close()
			return
		}
		if d := s.deviceFor(key.ID, m.MachineID); d != nil {
			deviceID = d.ID
		}
	}

	cc := &clientConn{
		keyID:       key.ID,
		name:        key.Name,
		deviceID:    deviceID,
		clientVer:   m.ClientVersion,
		conn:        c,
		remote:      c.C.RemoteAddr().String(),
		connectedAt: time.Now(),
		done:        make(chan struct{}),
	}
	cc.lastSeen.Store(time.Now().Unix())

	s.mu.Lock()
	old := s.clients[key.ID]
	s.clients[key.ID] = cc
	s.mu.Unlock()
	if old != nil {
		old.close()
	}
	s.store.SetLastSeen(key.ID, time.Now())

	if err := c.WriteMessage(&wire.Message{
		Type:          "auth_ok",
		Services:      s.serviceInfosForKey(key, true),
		ServerVersion: wire.Version,
		KeyID:         key.ID,
	}); err != nil {
		s.dropClient(cc)
		return
	}
	s.log.Printf("客户端上线: %s (%s) from %s", key.Name, key.ID, cc.remote)
	go s.pingLoop(c, cc.done)
	s.clientReadLoop(cc)
}

func (s *Server) dropClient(cc *clientConn) {
	s.mu.Lock()
	if s.clients[cc.keyID] == cc {
		delete(s.clients, cc.keyID)
	}
	s.mu.Unlock()
	cc.close()
	s.log.Printf("客户端下线: %s", cc.name)
}

func (s *Server) clientReadLoop(cc *clientConn) {
	defer s.dropClient(cc)
	for {
		_ = cc.conn.SetReadDeadline(time.Now().Add(s.cfg.ClientTimeout))
		m, err := cc.conn.ReadMessage()
		if err != nil {
			return
		}
		cc.lastSeen.Store(time.Now().Unix())
		switch m.Type {
		case "ping":
			_ = cc.conn.WriteMessage(&wire.Message{Type: "pong", TS: m.TS})
		case "pong":
		case "dial_result":
			if m.OK != nil && !*m.OK {
				s.failStream(m.Stream, "客户端连接内网目标失败: "+m.Error)
			}
		}
	}
}

// --- receivers -------------------------------------------------------------

func (s *Server) handleReceiverAuth(c *wire.Conn, m *wire.Message) {
	deviceID := m.DeviceID
	if subtle.ConstantTimeCompare([]byte(m.Token), []byte(s.receiverToken)) != 1 {
		// Not the global receiver token: accept a key token whose device has
		// been approved as a receiver by an administrator.
		key := s.store.FindByToken(m.Token)
		if key == nil || !s.ownerActive(key.OwnerID) {
			_ = c.WriteMessage(&wire.Message{Type: "auth_err", Error: "invalid receiver token"})
			_ = c.Close()
			return
		}
		role, status := s.deviceRoleFor(key.ID, m.MachineID)
		switch {
		case status == deviceDenied:
			_ = c.WriteMessage(&wire.Message{Type: "auth_err", Error: "该设备已被管理员拒绝"})
			_ = c.Close()
			return
		case status != deviceApproved:
			_ = c.WriteMessage(&wire.Message{Type: "device_pending", Error: "设备尚未审批"})
			_ = c.Close()
			return
		case role != deviceRoleReceiver:
			_ = c.WriteMessage(&wire.Message{Type: "auth_err", Error: "该设备被分配为发送端，不能作为接收端上线"})
			_ = c.Close()
			return
		}
		if d := s.deviceFor(key.ID, m.MachineID); d != nil {
			deviceID = d.ID
		}
	}
	rc := &receiverConn{
		id:          wire.RandomID("rcv_"),
		deviceID:    deviceID,
		clientVer:   m.ClientVersion,
		conn:        c,
		remote:      c.C.RemoteAddr().String(),
		connectedAt: time.Now(),
		done:        make(chan struct{}),
	}
	s.mu.Lock()
	s.receivers[rc.id] = rc
	s.mu.Unlock()

	if err := c.WriteMessage(&wire.Message{Type: "auth_ok", ServerVersion: wire.Version}); err != nil {
		s.dropReceiver(rc)
		return
	}
	s.log.Printf("接收端上线: %s", rc.remote)
	go s.pingLoop(c, rc.done)
	s.receiverReadLoop(rc)
}

func (s *Server) dropReceiver(rc *receiverConn) {
	s.mu.Lock()
	if s.receivers[rc.id] == rc {
		delete(s.receivers, rc.id)
	}
	var ids []string
	for id, st := range s.streams {
		if st.recv == rc {
			ids = append(ids, id)
		}
	}
	s.mu.Unlock()
	for _, id := range ids {
		s.failStream(id, "接收端已断开")
	}
	rc.close()
	s.log.Printf("接收端下线: %s", rc.remote)
}

func (s *Server) receiverReadLoop(rc *receiverConn) {
	defer s.dropReceiver(rc)
	for {
		_ = rc.conn.SetReadDeadline(time.Now().Add(s.cfg.ClientTimeout))
		m, err := rc.conn.ReadMessage()
		if err != nil {
			return
		}
		switch m.Type {
		case "ping":
			_ = rc.conn.WriteMessage(&wire.Message{Type: "pong", TS: m.TS})
		case "list":
			_ = rc.conn.WriteMessage(&wire.Message{Type: "services", Req: m.Req, Services: s.serviceList()})
		case "open":
			s.handleOpen(rc, m)
		}
	}
}

func (s *Server) serviceList() []wire.ServiceInfo {
	keys := s.store.List()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]wire.ServiceInfo, 0)
	for _, k := range keys {
		if !k.Enabled || !s.ownerActive(k.OwnerID) {
			continue
		}
		out = append(out, s.serviceInfosForKey(k, s.clients[k.ID] != nil)...)
	}
	return out
}

// serviceInfosForKey converts a key's services to wire.ServiceInfo values.
func (s *Server) serviceInfosForKey(k *Key, online bool) []wire.ServiceInfo {
	out := make([]wire.ServiceInfo, 0, len(k.Services))
	for _, sv := range k.Services {
		if !sv.Enabled {
			continue
		}
		out = append(out, wire.ServiceInfo{
			Name:     sv.Name,
			Protocol: sv.Protocol,
			Online:   online,
			Target:   sv.Target(),
			Note:     sv.Note,
			KeyID:    k.ID,
			KeyName:  k.Name,
		})
	}
	return out
}

// pushServiceList pushes the current service list to every connected peer so
// changes made in the admin service management (新增 / 停用 / 删除服务) take
// effect without reconnecting:
//   - clients get only their own key's services (the "sender" view);
//   - receivers get the global list; a receiver that still has a local
//     mapping for a service that is no longer in the list stops it.
//
// The message uses Type "services" with an empty Req, which distinguishes an
// unsolicited push from the reply to a receiver's "list" request.
func (s *Server) pushServiceList() {
	s.mu.Lock()
	recvs := make([]*receiverConn, 0, len(s.receivers))
	for _, rc := range s.receivers {
		recvs = append(recvs, rc)
	}
	ccs := make([]*clientConn, 0, len(s.clients))
	for _, cc := range s.clients {
		ccs = append(ccs, cc)
	}
	s.mu.Unlock()

	if len(recvs) > 0 {
		list := s.serviceList()
		for _, rc := range recvs {
			_ = rc.conn.WriteMessage(&wire.Message{Type: "services", Services: list})
		}
	}
	for _, cc := range ccs {
		key, ok := s.store.Get(cc.keyID)
		if !ok {
			continue
		}
		_ = cc.conn.WriteMessage(&wire.Message{Type: "services", Services: s.serviceInfosForKey(key, true)})
	}
}

// failStreamsForService aborts pending streams belonging to one service.
func (s *Server) failStreamsForService(keyID, serviceName, reason string) {
	s.mu.Lock()
	var ids []string
	for id, st := range s.streams {
		if st.keyID == keyID && st.service == serviceName {
			ids = append(ids, id)
		}
	}
	s.mu.Unlock()
	for _, id := range ids {
		s.failStream(id, reason)
	}
}

func (s *Server) handleOpen(rc *receiverConn, m *wire.Message) {
	fail := func(msg string) {
		_ = rc.conn.WriteMessage(&wire.Message{Type: "open_err", Req: m.Req, Error: msg})
	}
	if m.Service == "" {
		fail("缺少 service 参数")
		return
	}
	key, svc := s.store.FindService(m.Service)
	if key == nil || svc == nil {
		fail("服务不存在: " + m.Service)
		return
	}
	if !key.Enabled {
		fail("服务所属密钥已停用: " + m.Service)
		return
	}
	if !svc.Enabled {
		fail("服务已停用: " + m.Service)
		return
	}
	if !s.ownerActive(key.OwnerID) {
		fail("服务所属账号已停用: " + m.Service)
		return
	}

	s.mu.Lock()
	cc := s.clients[key.ID]
	if cc == nil {
		s.mu.Unlock()
		fail("客户端不在线: " + m.Service)
		return
	}
	st := &stream{
		id:        wire.RandomID("s_"),
		ticket:    wire.RandomToken(""),
		keyID:     key.ID,
		service:   svc.Name,
		protocol:  svc.Protocol,
		target:    svc.Target(),
		createdAt: time.Now(),
		recvReq:   m.Req,
		recv:      rc,
	}
	s.streams[st.id] = st
	s.mu.Unlock()

	if err := cc.conn.WriteMessage(&wire.Message{Type: "dial", Stream: st.id, Ticket: st.ticket, Target: st.target}); err != nil {
		s.failStream(st.id, "客户端连接已断开")
		return
	}
	_ = rc.conn.WriteMessage(&wire.Message{
		Type:     "open_ok",
		Req:      m.Req,
		Stream:   st.id,
		Ticket:   st.ticket,
		Protocol: svc.Protocol,
		Service:  svc.Name,
	})
}

// --- data connections & relay ---------------------------------------------

func (s *Server) handleDataAuth(c *wire.Conn, m *wire.Message) {
	s.mu.Lock()
	st := s.streams[m.Stream]
	if st == nil || st.ticket == "" || subtle.ConstantTimeCompare([]byte(m.Ticket), []byte(st.ticket)) != 1 {
		s.mu.Unlock()
		_ = c.Close()
		return
	}
	switch m.Side {
	case "client":
		if st.clientData != nil {
			s.mu.Unlock()
			_ = c.Close()
			return
		}
		st.clientData = c
	case "receiver":
		if st.recvData != nil {
			s.mu.Unlock()
			_ = c.Close()
			return
		}
		st.recvData = c
	default:
		s.mu.Unlock()
		_ = c.Close()
		return
	}
	ready := st.clientData != nil && st.recvData != nil && !st.started
	if ready {
		st.started = true
	}
	s.mu.Unlock()

	if ready {
		go s.relayStream(st)
	}
}

func (s *Server) relayStream(st *stream) {
	defer func() {
		_ = st.clientData.Close()
		_ = st.recvData.Close()
		s.mu.Lock()
		delete(s.streams, st.id)
		s.mu.Unlock()
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // down: client -> receiver
		defer wg.Done()
		n, _ := io.Copy(st.recvData.C, st.clientData.R)
		atomic.AddUint64(&st.down, uint64(n))
		closeWrite(st.recvData.C)
	}()
	go func() { // up: receiver -> client
		defer wg.Done()
		n, _ := io.Copy(st.clientData.C, st.recvData.R)
		atomic.AddUint64(&st.up, uint64(n))
		closeWrite(st.clientData.C)
	}()
	wg.Wait()

	up := atomic.LoadUint64(&st.up)
	down := atomic.LoadUint64(&st.down)
	s.upBytes.Add(up)
	s.downBytes.Add(down)
	if up+down > 0 {
		s.store.AddTraffic(st.keyID, up, down)
	}
}

type closeWriter interface{ CloseWrite() error }

func closeWrite(c net.Conn) {
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
	}
}

// failStream aborts a pending stream and tells the receiver, if any.
func (s *Server) failStream(streamID, msg string) {
	s.mu.Lock()
	st := s.streams[streamID]
	if st == nil || st.started {
		s.mu.Unlock()
		return
	}
	delete(s.streams, streamID)
	s.mu.Unlock()

	if st.recv != nil {
		_ = st.recv.conn.WriteMessage(&wire.Message{Type: "stream_err", Stream: streamID, Error: msg})
	}
	if st.clientData != nil {
		_ = st.clientData.Close()
	}
	if st.recvData != nil {
		_ = st.recvData.Close()
	}
}

func (s *Server) reapLoop(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.mu.Lock()
			var stale []string
			for id, st := range s.streams {
				if !st.started && time.Since(st.createdAt) > s.cfg.DialTimeout {
					stale = append(stale, id)
				}
			}
			s.mu.Unlock()
			for _, id := range stale {
				s.failStream(id, "等待客户端数据连接超时")
			}
		}
	}
}

func (s *Server) pingLoop(c *wire.Conn, stop <-chan struct{}) {
	t := time.NewTicker(s.cfg.PingInterval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			if err := c.WriteMessage(&wire.Message{Type: "ping", TS: time.Now().Unix()}); err != nil {
				_ = c.Close()
				return
			}
		}
	}
}
