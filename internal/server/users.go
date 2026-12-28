package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"natproxy/internal/wire"
)

const (
	roleAdmin = "admin"
	roleUser  = "user"

	// adminUserID is the stable id of the built-in admin account. The admin
	// token configured through --admin-token / NP_ADMIN_TOKEN always acts as
	// this account. It cannot be disabled or deleted.
	adminUserID   = "u_admin"
	adminUsername = "admin"

	passwordScheme     = "pbkdf2-sha256"
	passwordIterations = 210000
	passwordKeyLen     = 32
	passwordSaltLen    = 16
)

var usernameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$`)

// User is an admin-console account. Passwords are stored as salted PBKDF2
// hashes, never in plain text. Keys belong to a user (multi-tenant).
type User struct {
	ID           string    `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"password_hash,omitempty"`
	Role         string    `json:"role"` // admin | user
	Enabled      bool      `json:"enabled"`
	Builtin      bool      `json:"builtin,omitempty"`
	Note         string    `json:"note,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
	LastLoginAt  time.Time `json:"last_login_at"`
}

func (u *User) clone() *User {
	c := *u
	return &c
}

func (u *User) hasPassword() bool { return u.PasswordHash != "" }

// IsAdmin reports whether the user has administrator privileges.
func (u *User) IsAdmin() bool { return u.Role == roleAdmin }

type userFile struct {
	Version int     `json:"version"`
	Users   []*User `json:"users"`
}

// UserStore persists accounts in <dataDir>/users.json.
type UserStore struct {
	path string

	mu    sync.Mutex
	users []*User
}

// NewUserStore loads (or initialises) <dataDir>/users.json. A built-in
// "admin" account is always present; it initially has no password and can be
// reached with the admin token.
func NewUserStore(dataDir string) (*UserStore, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	s := &UserStore{path: filepath.Join(dataDir, "users.json")}
	b, err := os.ReadFile(s.path)
	switch {
	case err == nil:
		if err := s.load(b); err != nil {
			return nil, fmt.Errorf("parse %s: %w", s.path, err)
		}
	case errors.Is(err, os.ErrNotExist):
	default:
		return nil, fmt.Errorf("read %s: %w", s.path, err)
	}

	changed := false
	if len(s.users) == 0 && err != nil {
		changed = true
	}
	var admin *User
	for _, u := range s.users {
		if u.ID == adminUserID {
			admin = u
			break
		}
	}
	if admin == nil {
		now := time.Now()
		admin = &User{
			ID: adminUserID, Username: adminUsername, Role: roleAdmin,
			Enabled: true, Builtin: true, CreatedAt: now, UpdatedAt: now,
		}
		s.users = append([]*User{admin}, s.users...)
		changed = true
	}
	// Keep the built-in account safe even if users.json was hand-edited.
	if admin.Role != roleAdmin || !admin.Enabled || !admin.Builtin || admin.Username == "" {
		admin.Role = roleAdmin
		admin.Enabled = true
		admin.Builtin = true
		if admin.Username == "" {
			admin.Username = adminUsername
		}
		changed = true
	}
	if changed {
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *UserStore) load(b []byte) error {
	var f userFile
	if err := json.Unmarshal(b, &f); err != nil {
		return err
	}
	for _, u := range f.Users {
		if u == nil || u.ID == "" {
			continue
		}
		if u.Role != roleAdmin && u.Role != roleUser {
			u.Role = roleUser
		}
		s.users = append(s.users, u)
	}
	return nil
}

func (s *UserStore) saveLocked() error {
	f := userFile{Version: 1, Users: s.users}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// List returns copies of all users, built-in admin first.
func (s *UserStore) List() []*User {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*User, 0, len(s.users))
	for _, u := range s.users {
		out = append(out, u.clone())
	}
	return out
}

// Get returns a copy of a user by id.
func (s *UserStore) Get(id string) (*User, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.users {
		if u.ID == id {
			return u.clone(), true
		}
	}
	return nil, false
}

// FindByUsername looks up a user by username (case-insensitive).
func (s *UserStore) FindByUsername(username string) (*User, bool) {
	username = strings.TrimSpace(username)
	if username == "" {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.users {
		if strings.EqualFold(u.Username, username) {
			return u.clone(), true
		}
	}
	return nil, false
}

func (s *UserStore) usernameTakenLocked(username, exceptID string) bool {
	for _, u := range s.users {
		if u.ID != exceptID && strings.EqualFold(u.Username, username) {
			return true
		}
	}
	return false
}

// Create adds a new account. passwordHash must already be hashed.
func (s *UserStore) Create(username, passwordHash, role, note string, enabled bool) (*User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	username = strings.TrimSpace(username)
	if !usernameRE.MatchString(username) {
		return nil, errors.New("用户名需为 3-32 位字母、数字、_ . -，且以字母或数字开头")
	}
	if s.usernameTakenLocked(username, "") {
		return nil, fmt.Errorf("用户名已存在: %s", username)
	}
	if role != roleAdmin && role != roleUser {
		return nil, errors.New("角色只能是 admin 或 user")
	}
	now := time.Now()
	u := &User{
		ID:           wire.RandomID("u_"),
		Username:     username,
		PasswordHash: passwordHash,
		Role:         role,
		Enabled:      enabled,
		Note:         strings.TrimSpace(note),
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	s.users = append(s.users, u)
	if err := s.saveLocked(); err != nil {
		s.users = s.users[:len(s.users)-1]
		return nil, err
	}
	return u.clone(), nil
}

// Update mutates a user through fn and persists it.
func (s *UserStore) Update(id string, fn func(*User) error) (*User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.users {
		if u.ID != id {
			continue
		}
		next := u.clone()
		if err := fn(next); err != nil {
			return nil, err
		}
		next.UpdatedAt = time.Now()
		*u = *next
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
		return u.clone(), nil
	}
	return nil, errors.New("user not found")
}

// Delete removes a user.
func (s *UserStore) Delete(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, u := range s.users {
		if u.ID == id {
			s.users = append(s.users[:i], s.users[i+1:]...)
			_ = s.saveLocked()
			return true
		}
	}
	return false
}

// SetLastLogin records the last successful login time.
func (s *UserStore) SetLastLogin(id string, t time.Time) {
	_, _ = s.Update(id, func(u *User) error {
		u.LastLoginAt = t
		return nil
	})
}

func validateUsername(username string) error {
	if !usernameRE.MatchString(username) {
		return errors.New("用户名需为 3-32 位字母、数字、_ . -，且以字母或数字开头")
	}
	return nil
}

func validatePassword(password string) error {
	if utf8.RuneCountInString(password) < 8 {
		return errors.New("密码至少 8 位")
	}
	if len(password) > 256 {
		return errors.New("密码过长")
	}
	if strings.TrimSpace(password) == "" {
		return errors.New("密码不能全为空格")
	}
	return nil
}

// hashPassword returns a self-describing PBKDF2-HMAC-SHA256 hash string.
func hashPassword(password string) (string, error) {
	salt := make([]byte, passwordSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk := pbkdf2SHA256([]byte(password), salt, passwordIterations, passwordKeyLen)
	return fmt.Sprintf("%s$%d$%s$%s", passwordScheme, passwordIterations,
		base64.RawURLEncoding.EncodeToString(salt),
		base64.RawURLEncoding.EncodeToString(dk)), nil
}

func verifyPassword(encoded, password string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != passwordScheme {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1 || iter > 2_000_000 {
		return false
	}
	salt, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(salt) == 0 || len(salt) > 64 {
		return false
	}
	want, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil || len(want) == 0 || len(want) > 64 {
		return false
	}
	got := pbkdf2SHA256([]byte(password), salt, iter, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// pbkdf2SHA256 implements PBKDF2 (RFC 8018) with HMAC-SHA256 using only the
// standard library, so the module stays compatible with Go 1.22.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	hLen := sha256.Size
	blocks := (keyLen + hLen - 1) / hLen
	out := make([]byte, 0, blocks*hLen)
	var idx [4]byte
	for block := 1; block <= blocks; block++ {
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		binary.BigEndian.PutUint32(idx[:], uint32(block))
		mac.Write(idx[:])
		u := mac.Sum(nil)
		t := make([]byte, hLen)
		copy(t, u)
		for i := 1; i < iter; i++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}
