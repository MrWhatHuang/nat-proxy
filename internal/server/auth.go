package server

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"natproxy/internal/wire"
)

const sessionTTL = 12 * time.Hour

type session struct {
	Token     string
	UserID    string
	Method    string // password | admin_token
	CreatedAt time.Time
	ExpiresAt time.Time
}

type authIdentity struct {
	User         *User
	SessionToken string // empty when authenticated with the static admin token
	AuthMethod   string // password | admin_token
}

type identityKey struct{}

func identityFrom(r *http.Request) *authIdentity {
	id, _ := r.Context().Value(identityKey{}).(*authIdentity)
	return id
}

// currentAdminToken returns the active admin token under lock.
func (s *Server) currentAdminToken() string {
	s.authMu.RLock()
	defer s.authMu.RUnlock()
	return s.adminToken
}

// AdminToken returns the token accepted by the admin API.
func (s *Server) AdminToken() string { return s.currentAdminToken() }

func tokenEquals(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (s *Server) newSessionLocked(userID, method string) *session {
	now := time.Now()
	for tok, sess := range s.sessions {
		if now.After(sess.ExpiresAt) {
			delete(s.sessions, tok)
		}
	}
	sess := &session{
		Token: wire.RandomToken("nps_"), UserID: userID, Method: method,
		CreatedAt: now, ExpiresAt: now.Add(sessionTTL),
	}
	s.sessions[sess.Token] = sess
	return sess
}

func (s *Server) lookupSession(token string) *session {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	sess := s.sessions[token]
	if sess == nil {
		return nil
	}
	if time.Now().After(sess.ExpiresAt) {
		delete(s.sessions, token)
		return nil
	}
	c := *sess
	return &c
}

func (s *Server) revokeSession(token string) {
	if token == "" {
		return
	}
	s.authMu.Lock()
	delete(s.sessions, token)
	s.authMu.Unlock()
}

// revokeUserSessions drops all sessions of a user, except keepToken when set.
func (s *Server) revokeUserSessions(userID, keepToken string) {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	for tok, sess := range s.sessions {
		if sess.UserID == userID && tok != keepToken {
			delete(s.sessions, tok)
		}
	}
}

// revokeAdminSessionsLocked drops sessions logged in as any admin account.
func (s *Server) revokeAdminSessionsLocked(keepToken string) {
	for tok, sess := range s.sessions {
		if tok == keepToken {
			continue
		}
		u, ok := s.users.Get(sess.UserID)
		if ok && u.IsAdmin() {
			delete(s.sessions, tok)
		}
	}
}

// authenticate resolves X-Admin-Token / Authorization: Bearer credentials.
// The static admin token remains supported for scripts and backwards
// compatibility; interactive logins use session tokens.
func (s *Server) authenticate(r *http.Request) (*authIdentity, bool) {
	tok := strings.TrimSpace(r.Header.Get("X-Admin-Token"))
	if tok == "" {
		a := r.Header.Get("Authorization")
		if len(a) > len("Bearer ") && strings.EqualFold(a[:len("Bearer ")], "Bearer ") {
			tok = strings.TrimSpace(a[len("Bearer "):])
		}
	}
	if tok == "" {
		return nil, false
	}
	if tokenEquals(tok, s.currentAdminToken()) {
		u, ok := s.users.Get(adminUserID)
		if !ok || !u.Enabled {
			return nil, false
		}
		return &authIdentity{User: u, AuthMethod: "admin_token"}, true
	}
	sess := s.lookupSession(tok)
	if sess == nil {
		return nil, false
	}
	u, ok := s.users.Get(sess.UserID)
	if !ok || !u.Enabled {
		s.revokeSession(sess.Token)
		return nil, false
	}
	return &authIdentity{User: u, SessionToken: sess.Token, AuthMethod: sess.Method}, true
}

func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) (*authIdentity, bool) {
	id := identityFrom(r)
	if id == nil || id.User == nil || !id.User.IsAdmin() {
		writeErr(w, http.StatusForbidden, "仅管理员可执行此操作")
		return nil, false
	}
	return id, true
}

// canAccessKey reports whether id may manage the key.
func canAccessKey(id *authIdentity, k *Key) bool {
	if id == nil || id.User == nil || k == nil {
		return false
	}
	return id.User.IsAdmin() || k.OwnerID == id.User.ID
}

type loginRequest struct {
	Username   string `json:"username"`
	Password   string `json:"password"`
	AdminToken string `json:"admin_token"`
}

type loginResponse struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
	Method    string    `json:"method"`
	User      userView  `json:"user"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法的 JSON")
		return
	}

	var (
		user   *User
		method string
	)
	if strings.TrimSpace(req.AdminToken) != "" {
		tok := strings.TrimSpace(req.AdminToken)
		if !tokenEquals(tok, s.currentAdminToken()) {
			writeErr(w, http.StatusUnauthorized, "管理员密钥错误")
			return
		}
		u, ok := s.users.Get(adminUserID)
		if !ok || !u.Enabled {
			writeErr(w, http.StatusUnauthorized, "管理员账号不可用")
			return
		}
		user, method = u, "admin_token"
	} else {
		username := strings.TrimSpace(req.Username)
		u, ok := s.users.FindByUsername(username)
		if !ok || !u.Enabled || !u.hasPassword() || !verifyPassword(u.PasswordHash, req.Password) {
			// Small delay smooths out online guessing without leaking which
			// part of the credentials was wrong.
			time.Sleep(80 * time.Millisecond)
			writeErr(w, http.StatusUnauthorized, "用户名或密码错误")
			return
		}
		user, method = u, "password"
	}

	s.users.SetLastLogin(user.ID, time.Now())
	if fresh, ok := s.users.Get(user.ID); ok {
		user = fresh
	}
	s.authMu.Lock()
	sess := s.newSessionLocked(user.ID, method)
	s.authMu.Unlock()

	writeJSON(w, http.StatusOK, loginResponse{
		Token: sess.Token, ExpiresAt: sess.ExpiresAt, Method: method, User: s.userView(user),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	id := identityFrom(r)
	if id != nil && id.SessionToken != "" {
		s.revokeSession(id.SessionToken)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	id := identityFrom(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"user":        s.userView(id.User),
		"auth_method": id.AuthMethod,
		"is_admin":    id.User.IsAdmin(),
	})
}

type changePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

func (s *Server) handleChangeOwnPassword(w http.ResponseWriter, r *http.Request) {
	id := identityFrom(r)
	var req changePasswordRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法的 JSON")
		return
	}
	user, ok := s.users.Get(id.User.ID)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "账号不存在")
		return
	}
	if user.hasPassword() && !verifyPassword(user.PasswordHash, req.CurrentPassword) {
		writeErr(w, http.StatusBadRequest, "当前密码不正确")
		return
	}
	if err := validatePassword(req.NewPassword); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	hash, err := hashPassword(req.NewPassword)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "生成密码哈希失败")
		return
	}
	updated, err := s.users.Update(user.ID, func(u *User) error {
		u.PasswordHash = hash
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Keep the current session, drop the others.
	s.revokeUserSessions(user.ID, id.SessionToken)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": s.userView(updated)})
}

type adminTokenRequest struct {
	Token string `json:"token"`
}

func validateAdminToken(tok string) error {
	if len(tok) < 8 {
		return errors.New("管理员密钥至少 8 位")
	}
	if len(tok) > 200 {
		return errors.New("管理员密钥过长")
	}
	for _, r := range tok {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return errors.New("管理员密钥不能包含空白或控制字符")
		}
	}
	return nil
}

func (s *Server) persistAdminToken(tok string) error {
	p := filepath.Join(s.cfg.DataDir, "admin-token")
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(tok+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// handleSetAdminToken resets the static administrator token. The new token
// takes precedence over --admin-token / NP_ADMIN_TOKEN on future restarts.
func (s *Server) handleSetAdminToken(w http.ResponseWriter, r *http.Request) {
	id, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req adminTokenRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法的 JSON")
		return
	}
	tok := strings.TrimSpace(req.Token)
	if tok == "" {
		tok = wire.RandomToken("adm_")
	}
	if err := validateAdminToken(tok); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if tokenEquals(tok, s.currentAdminToken()) {
		writeErr(w, http.StatusBadRequest, "新管理员密钥与当前密钥相同")
		return
	}
	if err := s.persistAdminToken(tok); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存管理员密钥失败: "+err.Error())
		return
	}
	s.authMu.Lock()
	s.adminToken = tok
	s.revokeAdminSessionsLocked(id.SessionToken)
	s.authMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"token": tok, "ok": true})
}
