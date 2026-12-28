package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

// userView is the API-safe view of an account (never includes password hash).
type userView struct {
	ID          string    `json:"id"`
	Username    string    `json:"username"`
	Role        string    `json:"role"`
	Enabled     bool      `json:"enabled"`
	Builtin     bool      `json:"builtin"`
	HasPassword bool      `json:"has_password"`
	Note        string    `json:"note,omitempty"`
	KeysTotal   int       `json:"keys_total"`
	KeysEnabled int       `json:"keys_enabled"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	LastLoginAt time.Time `json:"last_login_at"`
}

func buildUserView(u *User, keys []*Key) userView {
	v := userView{
		ID: u.ID, Username: u.Username, Role: u.Role, Enabled: u.Enabled,
		Builtin: u.Builtin, HasPassword: u.hasPassword(), Note: u.Note,
		CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt, LastLoginAt: u.LastLoginAt,
	}
	for _, k := range keys {
		if k.OwnerID != u.ID {
			continue
		}
		v.KeysTotal++
		if k.Enabled {
			v.KeysEnabled++
		}
	}
	return v
}

func (s *Server) userView(u *User) userView {
	return buildUserView(u, s.store.List())
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	users := s.users.List()
	keys := s.store.List()
	views := make([]userView, 0, len(users))
	for _, u := range users {
		views = append(views, buildUserView(u, keys))
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": views})
}

type createUserRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role"`
	Note     string `json:"note"`
	Enabled  *bool  `json:"enabled"`
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req createUserRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法的 JSON")
		return
	}
	username := strings.TrimSpace(req.Username)
	if err := validateUsername(username); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := validatePassword(req.Password); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	if role == "" {
		role = roleUser
	}
	if role != roleUser && role != roleAdmin {
		writeErr(w, http.StatusBadRequest, "角色只能是 admin 或 user")
		return
	}
	hash, err := hashPassword(req.Password)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "生成密码哈希失败")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	u, err := s.users.Create(username, hash, role, req.Note, enabled)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"user": s.userView(u)})
}

type patchUserRequest struct {
	Enabled *bool   `json:"enabled"`
	Note    *string `json:"note"`
}

func (s *Server) handlePatchUser(w http.ResponseWriter, r *http.Request) {
	id, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	targetID := r.PathValue("id")
	target, ok := s.users.Get(targetID)
	if !ok {
		writeErr(w, http.StatusNotFound, "用户不存在")
		return
	}
	var req patchUserRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法的 JSON")
		return
	}
	if req.Enabled != nil && !*req.Enabled {
		if target.Builtin {
			writeErr(w, http.StatusBadRequest, "内置管理员不能停用")
			return
		}
		if target.ID == id.User.ID {
			writeErr(w, http.StatusBadRequest, "不能停用当前登录账号")
			return
		}
	}
	updated, err := s.users.Update(targetID, func(u *User) error {
		if req.Enabled != nil {
			u.Enabled = *req.Enabled
		}
		if req.Note != nil {
			u.Note = strings.TrimSpace(*req.Note)
		}
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Enabled != nil && !*req.Enabled {
		s.revokeUserSessions(target.ID, "")
		for _, k := range s.store.ListByOwner(target.ID) {
			s.kickKey(k.ID)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": s.userView(updated)})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	target, ok := s.users.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "用户不存在")
		return
	}
	if target.Builtin {
		writeErr(w, http.StatusBadRequest, "内置管理员不能删除")
		return
	}
	if target.ID == id.User.ID {
		writeErr(w, http.StatusBadRequest, "不能删除当前登录账号")
		return
	}
	keyIDs := s.store.DeleteByOwner(target.ID)
	if !s.users.Delete(target.ID) {
		writeErr(w, http.StatusNotFound, "用户不存在")
		return
	}
	s.revokeUserSessions(target.ID, "")
	for _, kid := range keyIDs {
		s.kickKey(kid)
	}
	w.WriteHeader(http.StatusNoContent)
}

type resetPasswordRequest struct {
	Password string `json:"password"`
}

func (s *Server) handleResetUserPassword(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	targetID := r.PathValue("id")
	if _, ok := s.users.Get(targetID); !ok {
		writeErr(w, http.StatusNotFound, "用户不存在")
		return
	}
	var req resetPasswordRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法的 JSON")
		return
	}
	if err := validatePassword(req.Password); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	hash, err := hashPassword(req.Password)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "生成密码哈希失败")
		return
	}
	updated, err := s.users.Update(targetID, func(u *User) error {
		u.PasswordHash = hash
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.revokeUserSessions(targetID, "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": s.userView(updated)})
}
