package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	id := identityFrom(r)
	devices := s.devices.List()
	keys := s.store.List()
	keyByID := make(map[string]*Key, len(keys))
	for _, k := range keys {
		keyByID[k.ID] = k
	}
	// Snapshot live connections once (under the lock) so viewDevice can be
	// called without holding s.mu (viewDevice takes s.mu itself).
	type liveClient struct {
		keyID, deviceID, remote, clientVer string
		connectedAt                        time.Time
	}
	type liveReceiver struct {
		id, deviceID, remote, clientVer string
		connectedAt                     time.Time
	}
	s.mu.Lock()
	clients := make([]liveClient, 0, len(s.clients))
	for _, cc := range s.clients {
		clients = append(clients, liveClient{cc.keyID, cc.deviceID, cc.remote, cc.clientVer, cc.connectedAt})
	}
	receivers := make([]liveReceiver, 0, len(s.receivers))
	for _, rc := range s.receivers {
		receivers = append(receivers, liveReceiver{rc.id, rc.deviceID, rc.remote, rc.clientVer, rc.connectedAt})
	}
	s.mu.Unlock()

	out := make([]deviceView, 0, len(devices))
	seen := make(map[string]bool) // keyID of devices already represented
	for _, d := range devices {
		k := keyByID[d.KeyID]
		if !id.User.IsAdmin() && (k == nil || k.OwnerID != id.User.ID) {
			continue
		}
		out = append(out, s.viewDevice(d, k))
		seen[d.KeyID] = true
	}
	// Include currently online connections whose device record is missing
	// (e.g. legacy clients that did not report a machine id).
	for _, cc := range clients {
		k := keyByID[cc.keyID]
		if !id.User.IsAdmin() && (k == nil || k.OwnerID != id.User.ID) {
			continue
		}
		if seen[cc.keyID] {
			continue
		}
		out = append(out, s.onlineDeviceView("client", cc.keyID, cc.deviceID, "", cc.remote, cc.connectedAt, cc.clientVer, k))
	}
	for _, rc := range receivers {
		if rc.deviceID != "" {
			// already represented by its approved device record
			continue
		}
		// Legacy receiver using the global receiver token: show it as an
		// online receiver without an owner.
		if !id.User.IsAdmin() {
			continue
		}
		out = append(out, s.onlineDeviceView("receiver", "", rc.id, "", rc.remote, rc.connectedAt, rc.clientVer, nil))
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": out})
}

type deviceView struct {
	*Device
	KeyName     string `json:"key_name,omitempty"`
	OwnerName   string `json:"owner_name,omitempty"`
	Online      bool   `json:"online"`
	RemoteAddr  string `json:"remote_addr,omitempty"`
	ConnectedAt string `json:"connected_at,omitempty"`
	ClientVer   string `json:"client_version,omitempty"`
	ConnID      string `json:"conn_id,omitempty"` // key_id (client) or receiver id
}

// onlineDeviceView builds a view for a live connection that has no stored
// device record (legacy clients).
func (s *Server) onlineDeviceView(role, keyID, deviceID, machineID, remote string, connectedAt time.Time, clientVer string, k *Key) deviceView {
	d := &Device{
		ID:         deviceID,
		KeyID:      keyID,
		MachineID:  machineID,
		Role:       role,
		Status:     deviceApproved,
		RemoteAddr: remote,
		LastSeen:   connectedAt,
	}
	if k != nil {
		d.OwnerID = k.OwnerID
		d.Hostname = k.Name
	}
	v := s.viewDevice(d, k)
	v.Online = true
	v.RemoteAddr = remote
	v.ConnectedAt = connectedAt.Format(time.RFC3339)
	v.ClientVer = clientVer
	if role == deviceRoleClient {
		v.ConnID = keyID
	} else {
		v.ConnID = deviceID
	}
	return v
}

func (s *Server) viewDevice(d *Device, k *Key) deviceView {
	v := deviceView{Device: d}
	if k != nil {
		v.KeyName = k.Name
	}
	if u, ok := s.users.Get(d.OwnerID); ok {
		v.OwnerName = u.Username
	}
	s.mu.Lock()
	if d.Role == deviceRoleClient {
		if cc := s.clients[d.KeyID]; cc != nil {
			v.Online = true
			v.RemoteAddr = cc.remote
			v.ConnectedAt = cc.connectedAt.Format(time.RFC3339)
			v.ClientVer = cc.clientVer
			v.ConnID = d.KeyID
		}
	} else if d.Role == deviceRoleReceiver {
		for _, rc := range s.receivers {
			if rc.deviceID == d.ID {
				v.Online = true
				v.RemoteAddr = rc.remote
				v.ConnectedAt = rc.connectedAt.Format(time.RFC3339)
				v.ClientVer = rc.clientVer
				v.ConnID = rc.id
				break
			}
		}
	}
	s.mu.Unlock()
	return v
}

type approveDeviceRequest struct {
	Role string `json:"role"`
	Note string `json:"note"`
}

func (s *Server) handleApproveDevice(w http.ResponseWriter, r *http.Request) {
	id := identityFrom(r)
	dev, ok := s.devices.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "设备不存在")
		return
	}
	if !id.User.IsAdmin() && dev.OwnerID != id.User.ID {
		writeErr(w, http.StatusNotFound, "设备不存在")
		return
	}
	var req approveDeviceRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法的 JSON")
		return
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	updated, err := s.devices.Approve(dev.ID, role, req.Note)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// A role change invalidates any live session under the old role.
	s.clearKick(dev.KeyID)
	s.kickKey(dev.KeyID)
	writeJSON(w, http.StatusOK, map[string]any{"device": s.viewDevice(updated, s.mustKey(dev.KeyID))})
}

func (s *Server) handleDenyDevice(w http.ResponseWriter, r *http.Request) {
	id := identityFrom(r)
	dev, ok := s.devices.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "设备不存在")
		return
	}
	if !id.User.IsAdmin() && dev.OwnerID != id.User.ID {
		writeErr(w, http.StatusNotFound, "设备不存在")
		return
	}
	var req approveDeviceRequest
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req)
	updated, err := s.devices.Deny(dev.ID, req.Note)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.kickKey(dev.KeyID)
	writeJSON(w, http.StatusOK, map[string]any{"device": s.viewDevice(updated, s.mustKey(dev.KeyID))})
}

func (s *Server) handleDeleteDevice(w http.ResponseWriter, r *http.Request) {
	id := identityFrom(r)
	dev, ok := s.devices.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "设备不存在")
		return
	}
	if !id.User.IsAdmin() && dev.OwnerID != id.User.ID {
		writeErr(w, http.StatusNotFound, "设备不存在")
		return
	}
	s.devices.Delete(dev.ID)
	s.kickKey(dev.KeyID)
	w.WriteHeader(http.StatusNoContent)
}

type renameDeviceRequest struct {
	Name string `json:"name"`
}

// handleRenameDevice sets a custom display name for a device.
func (s *Server) handleRenameDevice(w http.ResponseWriter, r *http.Request) {
	id := identityFrom(r)
	dev, ok := s.devices.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "设备不存在")
		return
	}
	if !id.User.IsAdmin() && dev.OwnerID != id.User.ID {
		writeErr(w, http.StatusNotFound, "设备不存在")
		return
	}
	var req renameDeviceRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法的 JSON")
		return
	}
	updated, err := s.devices.Rename(dev.ID, req.Name)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"device": s.viewDevice(updated, s.mustKey(dev.KeyID))})
}

type kickConnRequest struct {
	Role string `json:"role"` // client | receiver
	ID   string `json:"id"`   // key_id for client, receiver id for receiver
}

// handleKickConn force-disconnects a live sender (client) or receiver.
func (s *Server) handleKickConn(w http.ResponseWriter, r *http.Request) {
	id := identityFrom(r)
	var req kickConnRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法的 JSON")
		return
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	switch role {
	case deviceRoleClient:
		key, ok := s.store.Get(req.ID)
		if !ok || (!id.User.IsAdmin() && key.OwnerID != id.User.ID) {
			writeErr(w, http.StatusNotFound, "连接不存在")
			return
		}
		s.mu.Lock()
		cc := s.clients[req.ID]
		s.mu.Unlock()
		if cc == nil {
			writeErr(w, http.StatusNotFound, "该发送端不在线")
			return
		}
		s.kickKeyPermanent(req.ID)
	case deviceRoleReceiver:
		s.mu.Lock()
		rc := s.receivers[req.ID]
		var ownerID string
		if rc != nil && rc.deviceID != "" {
			if d, ok := s.devices.Get(rc.deviceID); ok {
				ownerID = d.OwnerID
			}
		}
		s.mu.Unlock()
		if rc == nil {
			writeErr(w, http.StatusNotFound, "该接收端不在线")
			return
		}
		if !id.User.IsAdmin() && ownerID != id.User.ID {
			writeErr(w, http.StatusNotFound, "连接不存在")
			return
		}
		rc.close()
	default:
		writeErr(w, http.StatusBadRequest, "role 只能是 client 或 receiver")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) mustKey(keyID string) *Key {
	k, _ := s.store.Get(keyID)
	return k
}
