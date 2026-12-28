package server

import (
	"encoding/json"
	"net/http"
	"strings"
)

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	id := identityFrom(r)
	devices := s.devices.List()
	keys := s.store.List()
	keyByID := make(map[string]*Key, len(keys))
	for _, k := range keys {
		keyByID[k.ID] = k
	}
	out := make([]deviceView, 0, len(devices))
	for _, d := range devices {
		k := keyByID[d.KeyID]
		if !id.User.IsAdmin() && (k == nil || k.OwnerID != id.User.ID) {
			continue
		}
		out = append(out, s.viewDevice(d, k))
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": out})
}

type deviceView struct {
	*Device
	KeyName   string `json:"key_name,omitempty"`
	OwnerName string `json:"owner_name,omitempty"`
	Online    bool   `json:"online"`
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
		v.Online = s.clients[d.KeyID] != nil
	} else if d.Role == deviceRoleReceiver {
		for _, rc := range s.receivers {
			if rc.deviceID == d.ID {
				v.Online = true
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

func (s *Server) mustKey(keyID string) *Key {
	k, _ := s.store.Get(keyID)
	return k
}
