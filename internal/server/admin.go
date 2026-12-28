package server

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"natproxy/internal/wire"
)

//go:embed admin.html
var adminHTML []byte

//go:embed login.html
var loginHTML []byte

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": wire.Version})
	})
	mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/auth/logout", s.auth(s.handleLogout))
	mux.HandleFunc("GET /api/me", s.auth(s.handleMe))
	mux.HandleFunc("POST /api/me/password", s.auth(s.handleChangeOwnPassword))
	mux.HandleFunc("POST /api/settings/admin-token", s.auth(s.handleSetAdminToken))
	mux.HandleFunc("GET /api/overview", s.auth(s.handleOverview))
	mux.HandleFunc("GET /api/keys", s.auth(s.handleListKeys))
	mux.HandleFunc("POST /api/keys", s.auth(s.handleCreateKey))
	mux.HandleFunc("PATCH /api/keys/{id}", s.auth(s.handlePatchKey))
	mux.HandleFunc("DELETE /api/keys/{id}", s.auth(s.handleDeleteKey))
	mux.HandleFunc("POST /api/keys/{id}/rotate", s.auth(s.handleRotateKey))
	mux.HandleFunc("POST /api/keys/{id}/services", s.auth(s.handleCreateService))
	mux.HandleFunc("PATCH /api/keys/{id}/services/{sid}", s.auth(s.handlePatchService))
	mux.HandleFunc("DELETE /api/keys/{id}/services/{sid}", s.auth(s.handleDeleteService))
	mux.HandleFunc("GET /api/connections", s.auth(s.handleConnections))
	mux.HandleFunc("GET /api/users", s.auth(s.handleListUsers))
	mux.HandleFunc("POST /api/users", s.auth(s.handleCreateUser))
	mux.HandleFunc("PATCH /api/users/{id}", s.auth(s.handlePatchUser))
	mux.HandleFunc("DELETE /api/users/{id}", s.auth(s.handleDeleteUser))
	mux.HandleFunc("POST /api/users/{id}/password", s.auth(s.handleResetUserPassword))
	mux.HandleFunc("GET /api/devices", s.auth(s.handleListDevices))
	mux.HandleFunc("POST /api/devices/{id}/approve", s.auth(s.handleApproveDevice))
	mux.HandleFunc("POST /api/devices/{id}/deny", s.auth(s.handleDenyDevice))
	mux.HandleFunc("POST /api/devices/{id}/rename", s.auth(s.handleRenameDevice))
	mux.HandleFunc("DELETE /api/devices/{id}", s.auth(s.handleDeleteDevice))
	mux.HandleFunc("POST /api/devices/kick", s.auth(s.handleKickConn))
	// WebSocket upgrade tunnel: lets clients/receivers use an HTTPS reverse
	// proxy in front of the admin listener when the raw control port is blocked.
	mux.HandleFunc("GET /tunnel", s.handleTunnelUpgrade)
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		servePage(w, loginHTML)
	})
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		servePage(w, adminHTML)
	})
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

func servePage(w http.ResponseWriter, body []byte) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(body)
}

func (s *Server) handleTunnelUpgrade(w http.ResponseWriter, r *http.Request) {
	conn, err := wire.UpgradeWebSocket(w, r)
	if err != nil {
		http.Error(w, "websocket upgrade required: "+err.Error(), http.StatusBadRequest)
		return
	}
	s.handleConn(conn)
}

func (s *Server) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := s.authenticate(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized: 请先登录"})
			return
		}
		ctx := context.WithValue(r.Context(), identityKey{}, id)
		h(w, r.WithContext(ctx))
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// keyView is a Key plus its live runtime state.
type keyView struct {
	*Key
	Online        bool   `json:"online"`
	OwnerName     string `json:"owner_name,omitempty"`
	RemoteAddr    string `json:"remote_addr,omitempty"`
	ConnectedAt   string `json:"connected_at,omitempty"`
	ActiveStreams int    `json:"active_streams"`
	// ServicesOnline is the number of this key's services whose owning
	// client is currently online (a service is reachable only while its
	// key's client is connected).
	ServicesOnline int `json:"services_online"`
	ServicesTotal  int `json:"services_total"`
}

func (s *Server) viewKey(k *Key) keyView {
	v := keyView{Key: k}
	if u, ok := s.users.Get(k.OwnerID); ok {
		v.OwnerName = u.Username
	}
	s.mu.Lock()
	if cc := s.clients[k.ID]; cc != nil {
		v.Online = true
		v.RemoteAddr = cc.remote
		v.ConnectedAt = cc.connectedAt.Format(time.RFC3339)
	}
	for _, st := range s.streams {
		if st.keyID == k.ID {
			v.ActiveStreams++
		}
	}
	s.mu.Unlock()
	v.ServicesTotal = len(k.Services)
	if v.Online {
		// The key's client is connected, so all enabled services are online.
		for _, sv := range k.Services {
			if sv.Enabled {
				v.ServicesOnline++
			}
		}
	}
	return v
}

// keyForRequest returns the key only if the current identity may manage it.
func (s *Server) keyForRequest(r *http.Request, keyID string) (*Key, bool) {
	k, ok := s.store.Get(keyID)
	if !ok || !canAccessKey(identityFrom(r), k) {
		return nil, false
	}
	return k, true
}

func (s *Server) handleListKeys(w http.ResponseWriter, r *http.Request) {
	id := identityFrom(r)
	keys := s.store.List()
	views := make([]keyView, 0, len(keys))
	for _, k := range keys {
		if !canAccessKey(id, k) {
			continue
		}
		views = append(views, s.viewKey(k))
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": views})
}

type createKeyRequest struct {
	Name     string         `json:"name"`
	Note     string         `json:"note"`
	OwnerID  string         `json:"owner_id"`
	Enabled  *bool          `json:"enabled"`
	Services []serviceInput `json:"services"`
}

type serviceInput struct {
	Name       string `json:"name"`
	Protocol   string `json:"protocol"`
	TargetHost string `json:"target_host"`
	TargetPort int    `json:"target_port"`
	Note       string `json:"note"`
}

type patchKeyRequest struct {
	Name    *string `json:"name"`
	Note    *string `json:"note"`
	Enabled *bool   `json:"enabled"`
}

type servicePatchRequest struct {
	Name       *string `json:"name"`
	Protocol   *string `json:"protocol"`
	TargetHost *string `json:"target_host"`
	TargetPort *int    `json:"target_port"`
	Note       *string `json:"note"`
	Enabled    *bool   `json:"enabled"`
}

func normalizeProtocol(p string) (string, error) {
	p = strings.ToLower(strings.TrimSpace(p))
	if p == "" {
		return "tcp", nil
	}
	if p != "http" && p != "tcp" {
		return "", fmt.Errorf("protocol 只支持 http 或 tcp")
	}
	return p, nil
}

// normalizeTargetHost accepts an IP or hostname (and tolerates a pasted URL
// or host:port). If host contains a port and port is 0, the port is returned.
func normalizeTargetHost(raw string) (host string, port int, err error) {
	h := strings.TrimSpace(raw)
	h = strings.TrimPrefix(h, "http://")
	h = strings.TrimPrefix(h, "https://")
	h = strings.TrimSuffix(h, "/")
	if h == "" {
		return "", 0, fmt.Errorf("内网 IP/域名不能为空")
	}
	if strings.ContainsAny(h, " \t\r\n/") {
		return "", 0, fmt.Errorf("内网 IP 只填 IP 或域名")
	}
	if hh, pp, e := net.SplitHostPort(h); e == nil {
		if n, e2 := strconv.Atoi(pp); e2 == nil {
			return hh, n, nil
		}
	}
	return h, 0, nil
}

func validPort(p int) error {
	if p < 1 || p > 65535 {
		return fmt.Errorf("端口必须在 1-65535 之间")
	}
	return nil
}

func defaultServiceName(host string, port int) string {
	return fmt.Sprintf("%s-%d", host, port)
}

// cleanServiceInput validates a service definition and fills in defaults.
func cleanServiceInput(in serviceInput) (name, protocol, host string, port int, note string, err error) {
	protocol, err = normalizeProtocol(in.Protocol)
	if err != nil {
		return
	}
	host, port, err = normalizeTargetHost(in.TargetHost)
	if err != nil {
		return
	}
	if port == 0 {
		port = in.TargetPort
	}
	if err = validPort(port); err != nil {
		return
	}
	name = strings.TrimSpace(in.Name)
	if name == "" {
		name = defaultServiceName(host, port)
	}
	note = strings.TrimSpace(in.Note)
	return
}

func (s *Server) handleCreateKey(w http.ResponseWriter, r *http.Request) {
	id := identityFrom(r)
	var req createKeyRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法的 JSON")
		return
	}
	ownerID := id.User.ID
	if req.OwnerID != "" && req.OwnerID != ownerID {
		if !id.User.IsAdmin() {
			writeErr(w, http.StatusForbidden, "只能为自己创建密钥")
			return
		}
		if _, ok := s.users.Get(req.OwnerID); !ok {
			writeErr(w, http.StatusBadRequest, "所属用户不存在")
			return
		}
		ownerID = req.OwnerID
	}
	key, err := s.store.CreateKey(req.Name, req.Note, ownerID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	for _, in := range req.Services {
		name, proto, host, port, note, e := cleanServiceInput(in)
		if e != nil {
			s.store.Delete(key.ID)
			writeErr(w, http.StatusBadRequest, e.Error())
			return
		}
		if _, e := s.store.AddService(key.ID, name, proto, host, port, note); e != nil {
			s.store.Delete(key.ID)
			writeErr(w, http.StatusBadRequest, e.Error())
			return
		}
	}
	if req.Enabled != nil && !*req.Enabled {
		if k2, e := s.store.Update(key.ID, func(k *Key) error { k.Enabled = false; return nil }); e == nil {
			key = k2
		}
	}
	if fresh, ok := s.store.Get(key.ID); ok {
		key = fresh
	}
	writeJSON(w, http.StatusCreated, map[string]any{"key": s.viewKey(key)})
}

func (s *Server) handlePatchKey(w http.ResponseWriter, r *http.Request) {
	ident := identityFrom(r)
	keyID := r.PathValue("id")
	key, ok := s.store.Get(keyID)
	if !ok || !canAccessKey(ident, key) {
		writeErr(w, http.StatusNotFound, "密钥不存在")
		return
	}
	var req patchKeyRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法的 JSON")
		return
	}

	// Duplicate-name check must happen outside Store.Update (it holds the
	// store lock while the callback runs).
	if req.Name != nil {
		n := strings.TrimSpace(*req.Name)
		if n == "" {
			writeErr(w, http.StatusBadRequest, "密钥名不能为空")
			return
		}
		for _, other := range s.store.List() {
			if other.ID != keyID && other.OwnerID == key.OwnerID && strings.EqualFold(other.Name, n) {
				writeErr(w, http.StatusBadRequest, "密钥名已存在: "+n)
				return
			}
		}
	}

	key, err := s.store.Update(keyID, func(k *Key) error {
		if req.Name != nil {
			k.Name = strings.TrimSpace(*req.Name)
		}
		if req.Note != nil {
			k.Note = strings.TrimSpace(*req.Note)
		}
		if req.Enabled != nil {
			k.Enabled = *req.Enabled
		}
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Enabled != nil && !*req.Enabled {
		s.kickKey(keyID)
	} else if req.Enabled != nil && *req.Enabled {
		s.clearKick(keyID) // re-enabling lets the client connect again
	}
	writeJSON(w, http.StatusOK, map[string]any{"key": s.viewKey(key)})
}

func (s *Server) handleCreateService(w http.ResponseWriter, r *http.Request) {
	keyID := r.PathValue("id")
	if _, ok := s.keyForRequest(r, keyID); !ok {
		writeErr(w, http.StatusNotFound, "密钥不存在")
		return
	}
	var in serviceInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法的 JSON")
		return
	}
	name, proto, host, port, note, err := cleanServiceInput(in)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	sv, err := s.store.AddService(keyID, name, proto, host, port, note)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"service": sv})
}

func (s *Server) handlePatchService(w http.ResponseWriter, r *http.Request) {
	keyID := r.PathValue("id")
	svcID := r.PathValue("sid")
	if _, ok := s.keyForRequest(r, keyID); !ok {
		writeErr(w, http.StatusNotFound, "密钥不存在")
		return
	}
	var req servicePatchRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法的 JSON")
		return
	}
	sv, err := s.store.UpdateService(keyID, svcID, func(sv *Service) error {
		if req.Name != nil {
			sv.Name = strings.TrimSpace(*req.Name)
		}
		if req.Protocol != nil {
			p, e := normalizeProtocol(*req.Protocol)
			if e != nil {
				return e
			}
			sv.Protocol = p
		}
		if req.TargetHost != nil {
			h, p, e := normalizeTargetHost(*req.TargetHost)
			if e != nil {
				return e
			}
			sv.TargetHost = h
			if p != 0 {
				sv.TargetPort = p
			}
		}
		if req.TargetPort != nil {
			if e := validPort(*req.TargetPort); e != nil {
				return e
			}
			sv.TargetPort = *req.TargetPort
		}
		if req.Note != nil {
			sv.Note = strings.TrimSpace(*req.Note)
		}
		if req.Enabled != nil {
			sv.Enabled = *req.Enabled
		}
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"service": sv})
}

func (s *Server) handleDeleteService(w http.ResponseWriter, r *http.Request) {
	keyID := r.PathValue("id")
	svcID := r.PathValue("sid")
	key, ok := s.keyForRequest(r, keyID)
	if !ok {
		writeErr(w, http.StatusNotFound, "密钥不存在")
		return
	}
	var svcName string
	for _, sv := range key.Services {
		if sv.ID == svcID {
			svcName = sv.Name
			break
		}
	}
	if svcName == "" {
		writeErr(w, http.StatusNotFound, "服务不存在")
		return
	}
	if !s.store.DeleteService(keyID, svcID) {
		writeErr(w, http.StatusNotFound, "服务不存在")
		return
	}
	s.mu.Lock()
	var ids []string
	for id, st := range s.streams {
		if st.keyID == keyID && st.service == svcName {
			ids = append(ids, id)
		}
	}
	s.mu.Unlock()
	for _, id := range ids {
		s.failStream(id, "服务已删除: "+svcName)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDeleteKey(w http.ResponseWriter, r *http.Request) {
	keyID := r.PathValue("id")
	if _, ok := s.keyForRequest(r, keyID); !ok {
		writeErr(w, http.StatusNotFound, "密钥不存在")
		return
	}
	if !s.store.Delete(keyID) {
		writeErr(w, http.StatusNotFound, "密钥不存在")
		return
	}
	s.devices.DeleteByKey(keyID)
	s.kickKey(keyID)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRotateKey(w http.ResponseWriter, r *http.Request) {
	keyID := r.PathValue("id")
	if _, ok := s.keyForRequest(r, keyID); !ok {
		writeErr(w, http.StatusNotFound, "密钥不存在")
		return
	}
	key, err := s.store.Update(keyID, func(k *Key) error {
		k.Token = wire.RandomToken("npk_")
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusNotFound, "密钥不存在")
		return
	}
	s.kickKey(keyID)   // force the old-token client to re-auth with the new token
	s.clearKick(keyID) // rotating the key re-arms the client
	writeJSON(w, http.StatusOK, map[string]any{"key": s.viewKey(key)})
}

// kickKey closes a key's client connection and fails its pending streams.
func (s *Server) kickKey(id string) {
	s.mu.Lock()
	cc := s.clients[id]
	var ids []string
	for sid, st := range s.streams {
		if st.keyID == id {
			ids = append(ids, sid)
		}
	}
	s.mu.Unlock()
	if cc != nil {
		cc.close()
	}
	for _, sid := range ids {
		s.failStream(sid, "密钥已被修改或停用")
	}
}

// kickKeyPermanent force-offlines a key and prevents it from reconnecting
// until an administrator clears the mark (approve / enable / rotate).
func (s *Server) kickKeyPermanent(id string) {
	s.mu.Lock()
	s.kicked[id] = true
	cc := s.clients[id]
	var ids []string
	for sid, st := range s.streams {
		if st.keyID == id {
			ids = append(ids, sid)
		}
	}
	s.mu.Unlock()
	if cc != nil {
		// Tell the client it was kicked so it stops reconnecting.
		_ = cc.conn.WriteMessage(&wire.Message{Type: "auth_err", Error: "kicked: 已被管理员下线，请勿自动重连"})
		cc.close()
	}
	for _, sid := range ids {
		s.failStream(sid, "已被管理员下线")
	}
}

// clearKick removes the force-offline mark for a key.
func (s *Server) clearKick(id string) {
	s.mu.Lock()
	delete(s.kicked, id)
	s.mu.Unlock()
}

type overviewResponse struct {
	Version         string    `json:"version"`
	StartedAt       time.Time `json:"started_at"`
	ServerTime      time.Time `json:"server_time"`
	UptimeSeconds   int64     `json:"uptime_seconds"`
	KeysTotal       int       `json:"keys_total"`
	KeysEnabled     int       `json:"keys_enabled"`
	ClientsOnline   int       `json:"clients_online"`
	ReceiversOnline int       `json:"receivers_online"`
	ActiveStreams   int       `json:"active_streams"`
	PendingStreams  int       `json:"pending_streams"`
	BytesUp         uint64    `json:"bytes_up"`
	BytesDown       uint64    `json:"bytes_down"`
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	ident := identityFrom(r)
	isAdmin := ident.User.IsAdmin()
	allKeys := s.store.List()
	keys := make([]*Key, 0, len(allKeys))
	owned := make(map[string]bool)
	for _, k := range allKeys {
		if isAdmin || k.OwnerID == ident.User.ID {
			keys = append(keys, k)
			owned[k.ID] = true
		}
	}
	enabled := 0
	for _, k := range keys {
		if k.Enabled {
			enabled++
		}
	}
	s.mu.Lock()
	active, pending := 0, 0
	clientsOnline := 0
	bytesUp, bytesDown := s.upBytes.Load(), s.downBytes.Load()
	if isAdmin {
		clientsOnline = len(s.clients)
	} else {
		bytesUp, bytesDown = 0, 0
		// A key's own traffic counters are persisted and tenant-scoped.
		for _, k := range keys {
			bytesUp += k.BytesUp
			bytesDown += k.BytesDown
		}
		for keyID := range s.clients {
			if owned[keyID] {
				clientsOnline++
			}
		}
	}
	for _, st := range s.streams {
		if !isAdmin && !owned[st.keyID] {
			continue
		}
		if st.started {
			active++
		} else {
			pending++
		}
	}
	resp := overviewResponse{
		Version:         wire.Version,
		StartedAt:       s.started,
		ServerTime:      time.Now(),
		UptimeSeconds:   int64(time.Since(s.started).Seconds()),
		KeysTotal:       len(keys),
		KeysEnabled:     enabled,
		ClientsOnline:   clientsOnline,
		ReceiversOnline: len(s.receivers),
		ActiveStreams:   active,
		PendingStreams:  pending,
		BytesUp:         bytesUp,
		BytesDown:       bytesDown,
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, resp)
}

type clientInfo struct {
	KeyID       string    `json:"key_id"`
	Name        string    `json:"name"`
	RemoteAddr  string    `json:"remote_addr"`
	ConnectedAt time.Time `json:"connected_at"`
	LastSeen    int64     `json:"last_seen"`
}

type receiverInfo struct {
	ID          string    `json:"id"`
	RemoteAddr  string    `json:"remote_addr"`
	ConnectedAt time.Time `json:"connected_at"`
}

type streamInfo struct {
	ID        string    `json:"id"`
	KeyID     string    `json:"key_id,omitempty"`
	KeyName   string    `json:"key_name,omitempty"`
	Service   string    `json:"service"`
	Protocol  string    `json:"protocol"`
	Target    string    `json:"target"`
	Started   bool      `json:"started"`
	CreatedAt time.Time `json:"created_at"`
}

func (s *Server) handleConnections(w http.ResponseWriter, r *http.Request) {
	ident := identityFrom(r)
	isAdmin := ident.User.IsAdmin()
	allKeys := s.store.List()
	keyByID := make(map[string]*Key, len(allKeys))
	for _, k := range allKeys {
		keyByID[k.ID] = k
	}
	s.mu.Lock()
	clients := make([]clientInfo, 0, len(s.clients))
	for _, cc := range s.clients {
		k := keyByID[cc.keyID]
		if !isAdmin && (k == nil || k.OwnerID != ident.User.ID) {
			continue
		}
		clients = append(clients, clientInfo{
			KeyID: cc.keyID, Name: cc.name, RemoteAddr: cc.remote,
			ConnectedAt: cc.connectedAt, LastSeen: cc.lastSeen.Load(),
		})
	}
	receivers := make([]receiverInfo, 0, len(s.receivers))
	if isAdmin {
		for _, rc := range s.receivers {
			receivers = append(receivers, receiverInfo{ID: rc.id, RemoteAddr: rc.remote, ConnectedAt: rc.connectedAt})
		}
	}
	streams := make([]streamInfo, 0, len(s.streams))
	for _, st := range s.streams {
		k := keyByID[st.keyID]
		if !isAdmin && (k == nil || k.OwnerID != ident.User.ID) {
			continue
		}
		keyName := ""
		if k != nil {
			keyName = k.Name
		}
		streams = append(streams, streamInfo{
			ID: st.id, KeyID: st.keyID, KeyName: keyName, Service: st.service, Protocol: st.protocol,
			Target: st.target, Started: st.started, CreatedAt: st.createdAt,
		})
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"clients": clients, "receivers": receivers, "streams": streams})
}
