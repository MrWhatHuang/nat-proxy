package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"natproxy/internal/wire"
)

// Device status values.
const (
	devicePending  = "pending"
	deviceApproved = "approved"
	deviceDenied   = "denied"
)

// Device roles assigned by an administrator.
const (
	deviceRoleClient   = "client"   // sender: proxies intranet services out
	deviceRoleReceiver = "receiver" // receiver: maps services to local ports
)

// Device is a desktop client that registered itself with a key and is waiting
// for (or has received) an administrator's role assignment.
type Device struct {
	ID         string    `json:"id"`
	KeyID      string    `json:"key_id"`
	OwnerID    string    `json:"owner_id"`
	MachineID  string    `json:"machine_id"`
	Hostname   string    `json:"hostname"`
	Name       string    `json:"name,omitempty"` // admin-assigned display name
	OS         string    `json:"os"`
	Arch       string    `json:"arch"`
	AppVersion string    `json:"app_version"`
	Role       string    `json:"role"`   // client | receiver (set on approval)
	Status     string    `json:"status"` // pending | approved | denied
	Note       string    `json:"note,omitempty"`
	RemoteAddr string    `json:"remote_addr,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
	LastSeen   time.Time `json:"last_seen"`
}

func (d *Device) clone() *Device {
	c := *d
	return &c
}

type deviceFile struct {
	Version int       `json:"version"`
	Devices []*Device `json:"devices"`
}

// DeviceStore persists devices in <dataDir>/devices.json.
type DeviceStore struct {
	path string

	mu      sync.Mutex
	devices []*Device
}

// NewDeviceStore loads (or initialises) <dataDir>/devices.json.
func NewDeviceStore(dataDir string) (*DeviceStore, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	s := &DeviceStore{path: filepath.Join(dataDir, "devices.json")}
	b, err := os.ReadFile(s.path)
	switch {
	case err == nil:
		var f deviceFile
		if err := json.Unmarshal(b, &f); err != nil {
			return nil, fmt.Errorf("parse %s: %w", s.path, err)
		}
		s.devices = f.Devices
	case errors.Is(err, os.ErrNotExist):
	default:
		return nil, fmt.Errorf("read %s: %w", s.path, err)
	}
	return s, nil
}

func (s *DeviceStore) saveLocked() error {
	b, err := json.MarshalIndent(deviceFile{Version: 1, Devices: s.devices}, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// List returns copies of all devices, newest first.
func (s *DeviceStore) List() []*Device {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Device, 0, len(s.devices))
	for i := len(s.devices) - 1; i >= 0; i-- {
		out = append(out, s.devices[i].clone())
	}
	return out
}

// Get returns a copy of a device by id.
func (s *DeviceStore) Get(id string) (*Device, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.devices {
		if d.ID == id {
			return d.clone(), true
		}
	}
	return nil, false
}

// Register records a device report keyed by (keyID, machineID). A device that
// was already approved keeps its role; a denied device stays denied; a new or
// pending device is (re)set to pending.
func (s *DeviceStore) Register(keyID, ownerID, machineID, hostname, osName, arch, appVersion, remote string) (*Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	machineID = strings.TrimSpace(machineID)
	if machineID == "" {
		return nil, errors.New("缺少机器码")
	}
	now := time.Now()
	for _, d := range s.devices {
		if d.KeyID == keyID && d.MachineID == machineID {
			d.Hostname = hostname
			d.OS = osName
			d.Arch = arch
			d.AppVersion = appVersion
			d.RemoteAddr = remote
			d.LastSeen = now
			d.UpdatedAt = now
			if d.Status == "" {
				d.Status = devicePending
			}
			if err := s.saveLocked(); err != nil {
				return nil, err
			}
			return d.clone(), nil
		}
	}
	d := &Device{
		ID:         wire.RandomID("dev_"),
		KeyID:      keyID,
		OwnerID:    ownerID,
		MachineID:  machineID,
		Hostname:   hostname,
		OS:         osName,
		Arch:       arch,
		AppVersion: appVersion,
		Status:     devicePending,
		RemoteAddr: remote,
		CreatedAt:  now,
		UpdatedAt:  now,
		LastSeen:   now,
	}
	s.devices = append(s.devices, d)
	if err := s.saveLocked(); err != nil {
		s.devices = s.devices[:len(s.devices)-1]
		return nil, err
	}
	return d.clone(), nil
}

// Approve assigns a role to a device and marks it approved.
func (s *DeviceStore) Approve(id, role, note string) (*Device, error) {
	if role != deviceRoleClient && role != deviceRoleReceiver {
		return nil, errors.New("角色只能是 client（发送端）或 receiver（接收端）")
	}
	return s.update(id, func(d *Device) error {
		d.Role = role
		d.Status = deviceApproved
		if note != "" {
			d.Note = note
		}
		return nil
	})
}

// Deny marks a device as denied.
func (s *DeviceStore) Deny(id, note string) (*Device, error) {
	return s.update(id, func(d *Device) error {
		d.Status = deviceDenied
		if note != "" {
			d.Note = note
		}
		return nil
	})
}

// Rename sets a custom display name for a device. An empty name clears it so
// the UI falls back to the machine hostname.
func (s *DeviceStore) Rename(id, name string) (*Device, error) {
	name = strings.TrimSpace(name)
	if len([]rune(name)) > 64 {
		return nil, errors.New("设备名最多 64 个字符")
	}
	return s.update(id, func(d *Device) error {
		d.Name = name
		return nil
	})
}

// Delete removes a device.
func (s *DeviceStore) Delete(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, d := range s.devices {
		if d.ID == id {
			s.devices = append(s.devices[:i], s.devices[i+1:]...)
			_ = s.saveLocked()
			return true
		}
	}
	return false
}

// DeleteByKey removes all devices registered with a key.
func (s *DeviceStore) DeleteByKey(keyID string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ids []string
	kept := s.devices[:0]
	for _, d := range s.devices {
		if d.KeyID == keyID {
			ids = append(ids, d.ID)
			continue
		}
		kept = append(kept, d)
	}
	if len(ids) == 0 {
		return nil
	}
	s.devices = kept
	_ = s.saveLocked()
	return ids
}

func (s *DeviceStore) update(id string, fn func(*Device) error) (*Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.devices {
		if d.ID != id {
			continue
		}
		next := d.clone()
		if err := fn(next); err != nil {
			return nil, err
		}
		next.UpdatedAt = time.Now()
		*d = *next
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
		return d.clone(), nil
	}
	return nil, errors.New("device not found")
}

// --- control protocol: device registration ---------------------------------

// handleDeviceAuth handles the first message of a desktop client that reports
// its machine info and waits for the administrator to assign a role.
//
// Flow:
//  1. client -> {"type":"auth","role":"device","token":key,"machine_id":..}
//  2. server -> {"type":"device_pending","device_id":..}   (not yet approved)
//     or       {"type":"device_approved","assigned":"client|receiver"}
//     or       {"type":"device_denied","error":..}
//  3. while pending the client re-sends the same auth message; the server
//     answers again. Once approved the client reconnects with the concrete
//     role (client / receiver) using the same key.
func (s *Server) handleDeviceAuth(c *wire.Conn, m *wire.Message) {
	key := s.store.FindByToken(m.Token)
	if key == nil || !s.ownerActive(key.OwnerID) {
		_ = c.WriteMessage(&wire.Message{Type: "auth_err", Error: "invalid or disabled key"})
		_ = c.Close()
		return
	}
	dev, err := s.devices.Register(key.ID, key.OwnerID, m.MachineID, m.Hostname, m.OS, m.Arch, m.AppVersion, c.C.RemoteAddr().String())
	if err != nil {
		_ = c.WriteMessage(&wire.Message{Type: "auth_err", Error: err.Error()})
		_ = c.Close()
		return
	}
	switch dev.Status {
	case deviceApproved:
		_ = c.WriteMessage(&wire.Message{
			Type:       "device_approved",
			DeviceID:   dev.ID,
			Assigned:   dev.Role,
			DeviceName: dev.Hostname,
			KeyID:      key.ID,
		})
	case deviceDenied:
		_ = c.WriteMessage(&wire.Message{Type: "device_denied", DeviceID: dev.ID, Error: "该设备已被管理员拒绝"})
	default:
		_ = c.WriteMessage(&wire.Message{Type: "device_pending", DeviceID: dev.ID, DeviceName: dev.Hostname})
	}
	_ = c.Close()
}

// deviceFor returns the device record for a key+machine pair, if any.
func (s *Server) deviceFor(keyID, machineID string) *Device {
	if strings.TrimSpace(machineID) == "" {
		return nil
	}
	for _, d := range s.devices.List() {
		if d.KeyID == keyID && d.MachineID == machineID {
			return d
		}
	}
	return nil
}

// deviceRoleFor returns the assigned role for a key+machine pair when the
// device has been approved, and whether it is still pending/denied.
func (s *Server) deviceRoleFor(keyID, machineID string) (role string, status string) {
	if d := s.deviceFor(keyID, machineID); d != nil {
		return d.Role, d.Status
	}
	return "", ""
}
