package server

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"natproxy/internal/wire"
)

// Service is one endpoint reachable through a key: a service name plus the
// intranet target (host, port) and protocol. A key can own many services.
type Service struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Protocol   string    `json:"protocol"` // http | tcp
	TargetHost string    `json:"target_host"`
	TargetPort int       `json:"target_port"`
	Enabled    bool      `json:"enabled"`
	Note       string    `json:"note,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// Target returns host:port for dialing.
func (sv *Service) Target() string {
	return net.JoinHostPort(sv.TargetHost, strconv.Itoa(sv.TargetPort))
}

func (sv *Service) clone() *Service {
	c := *sv
	return &c
}

// Key is one proxy key: the credential a client uses to connect. One key can
// expose multiple services (e.g. one http and one tcp endpoint).
type Key struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Token     string     `json:"token"`
	OwnerID   string     `json:"owner_id,omitempty"` // owning user (multi-tenant)
	Enabled   bool       `json:"enabled"`
	Note      string     `json:"note,omitempty"`
	Services  []*Service `json:"services"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
	LastSeen  time.Time  `json:"last_seen,omitempty"`
	BytesUp   uint64     `json:"bytes_up"`
	BytesDown uint64     `json:"bytes_down"`
}

func (k *Key) clone() *Key {
	c := *k
	c.Services = make([]*Service, len(k.Services))
	for i, sv := range k.Services {
		c.Services[i] = sv.clone()
	}
	return &c
}

type storeFile struct {
	Version int    `json:"version"`
	Keys    []*Key `json:"keys"`
}

// Store is a small JSON-file backed key store. All access is serialised.
type Store struct {
	path string

	mu   sync.Mutex
	keys []*Key
}

// NewStore loads (or initialises) <dataDir>/keys.json.
func NewStore(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	s := &Store{path: filepath.Join(dataDir, "keys.json")}
	b, err := os.ReadFile(s.path)
	switch {
	case err == nil:
		if err := s.load(b); err != nil {
			return nil, fmt.Errorf("parse %s: %w", s.path, err)
		}
	case errors.Is(err, os.ErrNotExist):
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("read %s: %w", s.path, err)
	}
	return s, nil
}

// load reads a keys.json. It is also able to read the old format where a key
// had a single protocol/target_host/target_port (before multi-service).
func (s *Store) load(b []byte) error {
	var raw struct {
		Version int               `json:"version"`
		Keys    []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	for _, kb := range raw.Keys {
		var k Key
		if err := json.Unmarshal(kb, &k); err != nil {
			return err
		}
		if len(k.Services) == 0 {
			var legacy struct {
				Protocol   string `json:"protocol"`
				TargetHost string `json:"target_host"`
				TargetPort int    `json:"target_port"`
			}
			_ = json.Unmarshal(kb, &legacy)
			if legacy.Protocol != "" || legacy.TargetHost != "" {
				k.Services = []*Service{{
					ID:         wire.RandomID("sv_"),
					Name:       k.Name,
					Protocol:   legacy.Protocol,
					TargetHost: legacy.TargetHost,
					TargetPort: legacy.TargetPort,
					Enabled:    true,
					CreatedAt:  k.CreatedAt,
					UpdatedAt:  k.UpdatedAt,
				}}
			}
		}
		if k.Services == nil {
			k.Services = []*Service{}
		}
		// Services persisted before the Enabled field existed decode as false;
		// treat them as enabled so upgrades don't silently disable everything.
		for _, sv := range k.Services {
			if !sv.Enabled {
				sv.Enabled = true
			}
		}
		s.keys = append(s.keys, &k)
	}
	return nil
}

func (s *Store) saveLocked() error {
	f := storeFile{Version: 2, Keys: s.keys}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// List returns copies of all keys.
func (s *Store) List() []*Key {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Key, 0, len(s.keys))
	for _, k := range s.keys {
		out = append(out, k.clone())
	}
	return out
}

// ListByOwner returns copies of the keys owned by one user.
func (s *Store) ListByOwner(ownerID string) []*Key {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Key, 0)
	for _, k := range s.keys {
		if k.OwnerID == ownerID {
			out = append(out, k.clone())
		}
	}
	return out
}

// Get returns a copy of a key by id.
func (s *Store) Get(id string) (*Key, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.keys {
		if k.ID == id {
			return k.clone(), true
		}
	}
	return nil, false
}

// FindByToken looks up an enabled key by its secret token.
func (s *Store) FindByToken(token string) *Key {
	if token == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.keys {
		if subtle.ConstantTimeCompare([]byte(k.Token), []byte(token)) == 1 {
			if !k.Enabled {
				return nil
			}
			return k.clone()
		}
	}
	return nil
}

// FindService finds a service by service name across all keys. It returns
// the owning key and the service (both copies). Callers check key.Enabled.
func (s *Store) FindService(name string) (*Key, *Service) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.keys {
		for _, sv := range k.Services {
			if sv.Name == name {
				return k.clone(), sv.clone()
			}
		}
	}
	return nil, nil
}

func (s *Store) serviceNameTakenLocked(name, exceptServiceID string) bool {
	for _, k := range s.keys {
		for _, sv := range k.Services {
			if sv.ID != exceptServiceID && strings.EqualFold(sv.Name, name) {
				return true
			}
		}
	}
	return false
}

func (s *Store) keyNameTakenLocked(name, ownerID, exceptKeyID string) bool {
	for _, k := range s.keys {
		if k.ID != exceptKeyID && k.OwnerID == ownerID && strings.EqualFold(k.Name, name) {
			return true
		}
	}
	return false
}

// CreateKey adds a new (empty) key with a fresh id and token. Add services
// with AddService afterwards.
func (s *Store) CreateKey(name, note, ownerID string) (*Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name = strings.TrimSpace(name)
	id := wire.RandomID("k_")
	if name == "" {
		name = "key-" + strings.TrimPrefix(id, "k_")
	}
	if s.keyNameTakenLocked(name, ownerID, "") {
		return nil, fmt.Errorf("密钥名已存在: %s", name)
	}
	now := time.Now()
	k := &Key{
		ID: id, Name: name, Token: wire.RandomToken("npk_"), OwnerID: ownerID, Enabled: true, Note: strings.TrimSpace(note),
		Services: []*Service{}, CreatedAt: now, UpdatedAt: now,
	}
	s.keys = append(s.keys, k)
	if err := s.saveLocked(); err != nil {
		s.keys = s.keys[:len(s.keys)-1]
		return nil, err
	}
	return k.clone(), nil
}

// AssignOwnerlessKeys assigns legacy keys (without owner_id) to ownerID.
// It returns the number of keys that were migrated.
func (s *Store) AssignOwnerlessKeys(ownerID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, k := range s.keys {
		if k.OwnerID == "" {
			k.OwnerID = ownerID
			n++
		}
	}
	if n == 0 {
		return 0, nil
	}
	return n, s.saveLocked()
}

// Update mutates the key with the given id through fn and persists it.
// fn receives a copy; if it returns an error nothing is changed.
func (s *Store) Update(id string, fn func(*Key) error) (*Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.keys {
		if k.ID != id {
			continue
		}
		next := k.clone()
		if err := fn(next); err != nil {
			return nil, err
		}
		next.UpdatedAt = time.Now()
		*k = *next
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
		return k.clone(), nil
	}
	return nil, errors.New("key not found")
}

// Delete removes a key.
func (s *Store) Delete(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, k := range s.keys {
		if k.ID == id {
			s.keys = append(s.keys[:i], s.keys[i+1:]...)
			_ = s.saveLocked()
			return true
		}
	}
	return false
}

// DeleteByOwner removes all keys owned by ownerID and returns their ids.
func (s *Store) DeleteByOwner(ownerID string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ids []string
	kept := s.keys[:0]
	for _, k := range s.keys {
		if k.OwnerID == ownerID {
			ids = append(ids, k.ID)
			continue
		}
		kept = append(kept, k)
	}
	if len(ids) == 0 {
		return nil
	}
	s.keys = kept
	_ = s.saveLocked()
	return ids
}

// AddService appends a service to a key. Service names are globally unique.
func (s *Store) AddService(keyID, name, protocol, host string, port int, note string) (*Service, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("服务名不能为空")
	}
	var key *Key
	for _, k := range s.keys {
		if k.ID == keyID {
			key = k
			break
		}
	}
	if key == nil {
		return nil, errors.New("key not found")
	}
	if s.serviceNameTakenLocked(name, "") {
		return nil, fmt.Errorf("服务名已存在: %s", name)
	}
	now := time.Now()
	sv := &Service{
		ID: wire.RandomID("sv_"), Name: name, Protocol: protocol,
		TargetHost: host, TargetPort: port, Enabled: true, Note: strings.TrimSpace(note),
		CreatedAt: now, UpdatedAt: now,
	}
	key.Services = append(key.Services, sv)
	key.UpdatedAt = now
	if err := s.saveLocked(); err != nil {
		key.Services = key.Services[:len(key.Services)-1]
		return nil, err
	}
	return sv.clone(), nil
}

// UpdateService mutates one service of a key through fn.
func (s *Store) UpdateService(keyID, serviceID string, fn func(*Service) error) (*Service, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var key *Key
	var svc *Service
	for _, k := range s.keys {
		if k.ID != keyID {
			continue
		}
		key = k
		for _, sv := range k.Services {
			if sv.ID == serviceID {
				svc = sv
				break
			}
		}
		break
	}
	if key == nil || svc == nil {
		return nil, errors.New("service not found")
	}
	next := svc.clone()
	if err := fn(next); err != nil {
		return nil, err
	}
	if strings.TrimSpace(next.Name) == "" {
		return nil, errors.New("服务名不能为空")
	}
	if s.serviceNameTakenLocked(next.Name, serviceID) {
		return nil, fmt.Errorf("服务名已存在: %s", next.Name)
	}
	next.UpdatedAt = time.Now()
	*svc = *next
	key.UpdatedAt = time.Now()
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	return svc.clone(), nil
}

// DeleteService removes one service from a key.
func (s *Store) DeleteService(keyID, serviceID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.keys {
		if k.ID != keyID {
			continue
		}
		for i, sv := range k.Services {
			if sv.ID == serviceID {
				k.Services = append(k.Services[:i], k.Services[i+1:]...)
				k.UpdatedAt = time.Now()
				_ = s.saveLocked()
				return true
			}
		}
		return false
	}
	return false
}

// AddTraffic adds byte counters to a key.
func (s *Store) AddTraffic(id string, up, down uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.keys {
		if k.ID == id {
			k.BytesUp += up
			k.BytesDown += down
			_ = s.saveLocked()
			return
		}
	}
}

// SetLastSeen records when a key's client was last connected.
func (s *Store) SetLastSeen(id string, t time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.keys {
		if k.ID == id {
			k.LastSeen = t
			_ = s.saveLocked()
			return
		}
	}
}
