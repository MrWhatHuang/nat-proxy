package e2e

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"natproxy/internal/wire"
)

type testUser struct {
	ID          string `json:"id"`
	Username    string `json:"username"`
	Role        string `json:"role"`
	Enabled     bool   `json:"enabled"`
	Builtin     bool   `json:"builtin"`
	HasPassword bool   `json:"has_password"`
	KeysTotal   int    `json:"keys_total"`
	KeysEnabled int    `json:"keys_enabled"`
	Note        string `json:"note"`
}

type loginResp struct {
	Token  string   `json:"token"`
	Method string   `json:"method"`
	User   testUser `json:"user"`
}

func (e *env) apiBearer(method, path, bearer string, body any) (int, []byte) {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			e.t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://"+e.admin+path, rd)
	if err != nil {
		e.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (e *env) login(body map[string]any) (int, loginResp, string) {
	e.t.Helper()
	status, b := e.api("POST", "/api/auth/login", "", body)
	var lr loginResp
	if status == http.StatusOK {
		if err := json.Unmarshal(b, &lr); err != nil {
			e.t.Fatal(err)
		}
		return status, lr, ""
	}
	var er struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(b, &er)
	return status, lr, er.Error
}

func (e *env) createUser(username, password, role string) testUser {
	e.t.Helper()
	status, b := e.api("POST", "/api/users", e.adminToken, map[string]any{
		"username": username, "password": password, "role": role,
	})
	if status != http.StatusCreated {
		e.t.Fatalf("createUser %s: status=%d body=%s", username, status, b)
	}
	var r struct {
		User testUser `json:"user"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		e.t.Fatal(err)
	}
	return r.User
}

func TestAdminUIPages(t *testing.T) {
	e := newEnv(t)

	resp, err := http.Get("http://" + e.admin + "/")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	s := string(page)
	for _, want := range []string{
		"NAT Proxy 管理后台", `id="page-dashboard"`, `id="page-users"`,
		`id="page-keys"`, `id="page-settings"`, "用户管理", "密钥管理",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("admin page missing %q", want)
		}
	}
	if strings.Contains(s, `id="login-token"`) {
		t.Fatal("admin page still contains the old login modal")
	}

	// Login is now a standalone page.
	resp2, err := http.Get("http://" + e.admin + "/login")
	if err != nil {
		t.Fatal(err)
	}
	loginPage, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("GET /login: got %d", resp2.StatusCode)
	}
	ls := string(loginPage)
	for _, want := range []string{"账号密码", "管理员密钥", "不开放注册", "登录"} {
		if !strings.Contains(ls, want) {
			t.Fatalf("login page missing %q", want)
		}
	}
}

func TestAuthLoginAndAdminTokenReset(t *testing.T) {
	e := newEnv(t)

	// Admin token login yields an admin session.
	status, lr, _ := e.login(map[string]any{"admin_token": e.adminToken})
	if status != http.StatusOK || lr.Token == "" || lr.User.Role != "admin" || lr.Method != "admin_token" {
		t.Fatalf("admin token login: status=%d resp=%+v", status, lr)
	}
	status, b := e.apiBearer("GET", "/api/me", lr.Token, nil)
	if status != http.StatusOK || !strings.Contains(string(b), `"is_admin":true`) {
		t.Fatalf("me: %d %s", status, b)
	}

	// Wrong credentials are rejected.
	if status, _, _ := e.login(map[string]any{"username": "admin", "password": "wrong-password"}); status != http.StatusUnauthorized {
		t.Fatalf("admin has no password yet; login should be 401, got %d", status)
	}
	if status, _, _ := e.login(map[string]any{"admin_token": "wrong"}); status != http.StatusUnauthorized {
		t.Fatalf("wrong admin token login: got %d", status)
	}

	// The built-in admin can set its own password from settings (no current
	// password required for the initial password).
	status, b = e.apiBearer("POST", "/api/me/password", lr.Token, map[string]any{
		"current_password": "", "new_password": "AdminPass123!",
	})
	if status != http.StatusOK || !strings.Contains(string(b), `"has_password":true`) {
		t.Fatalf("set admin password: %d %s", status, b)
	}
	status, pwSession, _ := e.login(map[string]any{"username": "admin", "password": "AdminPass123!"})
	if status != http.StatusOK || pwSession.User.Role != "admin" || pwSession.Method != "password" {
		t.Fatalf("admin password login: %d %+v", status, pwSession)
	}
	if status, _, _ := e.login(map[string]any{"username": "ADMIN", "password": "AdminPass123!"}); status != http.StatusOK {
		t.Fatalf("username lookup should be case-insensitive, got %d", status)
	}

	// Current password is required once one exists.
	status, _ = e.apiBearer("POST", "/api/me/password", pwSession.Token, map[string]any{
		"current_password": "not-it", "new_password": "AdminPass456!",
	})
	if status != http.StatusBadRequest {
		t.Fatalf("wrong current password: want 400 got %d", status)
	}

	// Admin token reset: old token immediately stops working, current
	// session survives, other admin sessions are revoked, and the new token
	// is persisted to <data>/admin-token.
	_, tokenSession, _ := e.login(map[string]any{"admin_token": e.adminToken})
	newToken := "adm_new_e2e_token_123"
	status, b = e.apiBearer("POST", "/api/settings/admin-token", tokenSession.Token, map[string]any{"token": newToken})
	if status != http.StatusOK || !strings.Contains(string(b), newToken) {
		t.Fatalf("reset admin token: %d %s", status, b)
	}
	if status, _ := e.api("GET", "/api/keys", e.adminToken, nil); status != http.StatusUnauthorized {
		t.Fatalf("old admin token should be rejected, got %d", status)
	}
	if status, _ := e.api("GET", "/api/keys", newToken, nil); status != http.StatusOK {
		t.Fatalf("new admin token should work, got %d", status)
	}
	if status, _ := e.apiBearer("GET", "/api/me", tokenSession.Token, nil); status != http.StatusOK {
		t.Fatalf("current session should survive admin token reset, got %d", status)
	}
	if status, _ := e.apiBearer("GET", "/api/me", pwSession.Token, nil); status != http.StatusUnauthorized {
		t.Fatalf("other admin session should be revoked, got %d", status)
	}
	saved, err := os.ReadFile(filepath.Join(e.dataDir, "admin-token"))
	if err != nil || strings.TrimSpace(string(saved)) != newToken {
		t.Fatalf("persisted admin-token = %q err=%v", string(saved), err)
	}
	e.adminToken = newToken

	// A non-admin user cannot reset the admin token or list users.
	alice := e.createUser("alice", "AlicePass123!", "user")
	status, aliceSession, _ := e.login(map[string]any{"username": alice.Username, "password": "AlicePass123!"})
	if status != http.StatusOK || aliceSession.User.Role != "user" {
		t.Fatalf("alice login: %d %+v", status, aliceSession)
	}
	if status, _ := e.apiBearer("POST", "/api/settings/admin-token", aliceSession.Token, map[string]any{"token": "adm_should_not_apply"}); status != http.StatusForbidden {
		t.Fatalf("non-admin admin-token reset: want 403 got %d", status)
	}
	if status, _ := e.apiBearer("GET", "/api/users", aliceSession.Token, nil); status != http.StatusForbidden {
		t.Fatalf("non-admin list users: want 403 got %d", status)
	}
}

func TestMultiTenantUsersAndKeys(t *testing.T) {
	e := newEnv(t)

	alice := e.createUser("alice", "AlicePass123!", "user")
	if alice.ID == "" || alice.Role != "user" || !alice.Enabled || !alice.HasPassword || alice.Builtin {
		t.Fatalf("unexpected created user: %+v", alice)
	}
	if status, _ := e.api("POST", "/api/users", e.adminToken, map[string]any{
		"username": "alice", "password": "OtherPass123!",
	}); status != http.StatusBadRequest {
		t.Fatalf("duplicate username: want 400 got %d", status)
	}
	if status, _ := e.api("POST", "/api/users", e.adminToken, map[string]any{
		"username": "bob", "password": "short",
	}); status != http.StatusBadRequest {
		t.Fatalf("short password: want 400 got %d", status)
	}

	// Built-in admin cannot be disabled or deleted.
	if status, _ := e.api("PATCH", "/api/users/u_admin", e.adminToken, map[string]any{"enabled": false}); status != http.StatusBadRequest {
		t.Fatalf("disable builtin admin: want 400 got %d", status)
	}
	if status, _ := e.api("DELETE", "/api/users/u_admin", e.adminToken, nil); status != http.StatusBadRequest {
		t.Fatalf("delete builtin admin: want 400 got %d", status)
	}

	// Admin creates a key for itself, then alice logs in and cannot see or
	// mutate it.
	adminKey := e.createKey("admin-key", svcSpec{Name: "admin-svc", Protocol: "tcp", TargetHost: "127.0.0.1", TargetPort: 22})
	if adminKey.OwnerID != "u_admin" || adminKey.OwnerName != "admin" {
		t.Fatalf("admin key ownership: %+v", adminKey)
	}

	status, aliceSession, _ := e.login(map[string]any{"username": "alice", "password": "AlicePass123!"})
	if status != http.StatusOK {
		t.Fatalf("alice login: %d", status)
	}
	status, b := e.apiBearer("GET", "/api/keys", aliceSession.Token, nil)
	if status != http.StatusOK || strings.Contains(string(b), "admin-key") || !strings.Contains(string(b), `"keys":[]`) {
		t.Fatalf("alice should not see admin keys: %d %s", status, b)
	}
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{"PATCH", "/api/keys/" + adminKey.ID, map[string]any{"name": "hacked"}},
		{"DELETE", "/api/keys/" + adminKey.ID, nil},
		{"POST", "/api/keys/" + adminKey.ID + "/rotate", nil},
		{"POST", "/api/keys/" + adminKey.ID + "/services", svcSpec{Name: "hack-svc", Protocol: "tcp", TargetHost: "127.0.0.1", TargetPort: 1}},
	} {
		if status, _ := e.apiBearer(tc.method, tc.path, aliceSession.Token, tc.body); status != http.StatusNotFound {
			t.Fatalf("alice %s %s: want 404 got %d", tc.method, tc.path, status)
		}
	}

	// Alice creates her own key; owner is forced to herself.
	status, b = e.apiBearer("POST", "/api/keys", aliceSession.Token, map[string]any{"name": "home"})
	if status != http.StatusCreated {
		t.Fatalf("alice create key: %d %s", status, b)
	}
	var aliceKeyResp struct {
		Key keyInfo `json:"key"`
	}
	if err := json.Unmarshal(b, &aliceKeyResp); err != nil {
		t.Fatal(err)
	}
	aliceKey := aliceKeyResp.Key
	if aliceKey.OwnerID != alice.ID || aliceKey.OwnerName != "alice" {
		t.Fatalf("alice key ownership: %+v", aliceKey)
	}
	if status, _ := e.apiBearer("POST", "/api/keys", aliceSession.Token, map[string]any{"name": "home"}); status != http.StatusBadRequest {
		t.Fatalf("duplicate key name in same tenant: want 400 got %d", status)
	}
	// A non-admin cannot assign a key to somebody else.
	if status, _ := e.apiBearer("POST", "/api/keys", aliceSession.Token, map[string]any{"name": "other", "owner_id": "u_admin"}); status != http.StatusForbidden {
		t.Fatalf("alice assigning key to admin: want 403 got %d", status)
	}

	// Key names are scoped per owner: admin can also have a "home" key.
	adminHome := e.createKey("home")
	if adminHome.OwnerID != "u_admin" {
		t.Fatalf("admin home ownership: %+v", adminHome)
	}
	allKeys := e.listKeys()
	if len(allKeys) != 3 {
		t.Fatalf("admin should see 3 keys (2 own + 1 alice), got %+v", allKeys)
	}

	// Admin can create a key owned by another user.
	status, b = e.api("POST", "/api/keys", e.adminToken, map[string]any{"name": "alice-via-admin", "owner_id": alice.ID})
	if status != http.StatusCreated {
		t.Fatalf("admin create key for alice: %d %s", status, b)
	}
	var viaAdmin struct {
		Key keyInfo `json:"key"`
	}
	_ = json.Unmarshal(b, &viaAdmin)
	if viaAdmin.Key.OwnerID != alice.ID || viaAdmin.Key.OwnerName != "alice" {
		t.Fatalf("admin-created key ownership: %+v", viaAdmin.Key)
	}

	// Tenant-scoped overview counts.
	status, b = e.apiBearer("GET", "/api/overview", aliceSession.Token, nil)
	if status != http.StatusOK {
		t.Fatalf("alice overview: %d", status)
	}
	var ov struct {
		KeysTotal int `json:"keys_total"`
	}
	_ = json.Unmarshal(b, &ov)
	if ov.KeysTotal != 2 {
		t.Fatalf("alice overview keys_total: want 2 got %d (%s)", ov.KeysTotal, b)
	}
	status, b = e.api("GET", "/api/overview", e.adminToken, nil)
	var adminOv struct {
		KeysTotal int `json:"keys_total"`
	}
	_ = json.Unmarshal(b, &adminOv)
	if status != http.StatusOK || adminOv.KeysTotal != 4 {
		t.Fatalf("admin overview keys_total: want 4 got %d (%s)", adminOv.KeysTotal, b)
	}

	// User list is admin-only and reports key counts without password hashes.
	status, b = e.apiBearer("GET", "/api/users", aliceSession.Token, nil)
	if status != http.StatusForbidden {
		t.Fatalf("alice listing users: want 403 got %d", status)
	}
	status, b = e.api("GET", "/api/users", e.adminToken, nil)
	if status != http.StatusOK || strings.Contains(string(b), "password_hash") {
		t.Fatalf("admin list users: %d %s", status, b)
	}
	var ul struct {
		Users []testUser `json:"users"`
	}
	_ = json.Unmarshal(b, &ul)
	var foundAlice bool
	for _, u := range ul.Users {
		if u.ID == alice.ID {
			foundAlice = true
			if u.KeysTotal != 2 || u.KeysEnabled != 2 {
				t.Fatalf("alice key counts: %+v", u)
			}
		}
	}
	if !foundAlice {
		t.Fatalf("alice missing from user list: %+v", ul.Users)
	}

	// Disabling a user kicks their keys, revokes sessions and blocks login;
	// re-enabling the account restores access to the same key.
	status, _ = e.api("PATCH", "/api/users/"+alice.ID, e.adminToken, map[string]any{"enabled": false})
	if status != http.StatusOK {
		t.Fatalf("disable alice: got %d", status)
	}
	if status, _ := e.apiBearer("GET", "/api/me", aliceSession.Token, nil); status != http.StatusUnauthorized {
		t.Fatalf("disabled user's session should be 401, got %d", status)
	}
	if status, _, _ := e.login(map[string]any{"username": "alice", "password": "AlicePass123!"}); status != http.StatusUnauthorized {
		t.Fatalf("disabled user login: want 401 got %d", status)
	}
	keyAuthStatus := func(keyToken string) string {
		nc, err := wire.Dial(e.control, wire.DialOptions{Timeout: 2 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		defer nc.Close()
		conn := wire.NewConn(nc)
		if err := conn.WriteMessage(&wire.Message{Type: "auth", Role: "client", Token: keyToken}); err != nil {
			t.Fatal(err)
		}
		m, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("key auth read: %v", err)
		}
		return m.Type
	}
	if got := keyAuthStatus(aliceKey.Token); got != "auth_err" {
		t.Fatalf("disabled owner's key auth: got %q want auth_err", got)
	}
	status, _ = e.api("PATCH", "/api/users/"+alice.ID, e.adminToken, map[string]any{"enabled": true})
	if status != http.StatusOK {
		t.Fatalf("re-enable alice: got %d", status)
	}
	if got := keyAuthStatus(aliceKey.Token); got != "auth_ok" {
		t.Fatalf("re-enabled owner's key auth: got %q want auth_ok", got)
	}

	// Deleting a user removes their keys and kicks clients.
	status, _ = e.api("POST", "/api/keys/"+aliceKey.ID+"/rotate", e.adminToken, nil)
	if status != http.StatusOK {
		t.Fatalf("admin rotate alice key: got %d", status)
	}
	status, _ = e.apiBearer("POST", "/api/me/password", aliceSession.Token, map[string]any{"new_password": "x"})
	if status != http.StatusUnauthorized {
		// session was already revoked when disabled; sanity check only
		t.Fatalf("old session after disable: want 401 got %d", status)
	}
	status, _ = e.api("DELETE", "/api/users/"+alice.ID, e.adminToken, nil)
	if status != http.StatusNoContent {
		t.Fatalf("delete alice: got %d", status)
	}
	remaining := e.listKeys()
	for _, k := range remaining {
		if k.OwnerID == alice.ID {
			t.Fatalf("alice's key survived user deletion: %+v", k)
		}
	}
	if len(remaining) != 2 {
		t.Fatalf("want 2 admin keys after deleting alice, got %d", len(remaining))
	}
}

func TestChangeAndResetPassword(t *testing.T) {
	e := newEnv(t)
	alice := e.createUser("alice", "AlicePass123!", "user")

	status, s1, _ := e.login(map[string]any{"username": "alice", "password": "AlicePass123!"})
	if status != http.StatusOK {
		t.Fatalf("alice login 1: %d", status)
	}
	status, s2, _ := e.login(map[string]any{"username": "alice", "password": "AlicePass123!"})
	if status != http.StatusOK {
		t.Fatalf("alice login 2: %d", status)
	}

	if status, _ := e.apiBearer("POST", "/api/me/password", s1.Token, map[string]any{
		"current_password": "wrong", "new_password": "AlicePass456!",
	}); status != http.StatusBadRequest {
		t.Fatalf("wrong current password: want 400 got %d", status)
	}
	if status, _ := e.apiBearer("POST", "/api/me/password", s1.Token, map[string]any{
		"current_password": "AlicePass123!", "new_password": "short",
	}); status != http.StatusBadRequest {
		t.Fatalf("short new password: want 400 got %d", status)
	}
	status, b := e.apiBearer("POST", "/api/me/password", s1.Token, map[string]any{
		"current_password": "AlicePass123!", "new_password": "AlicePass456!",
	})
	if status != http.StatusOK {
		t.Fatalf("change password: %d %s", status, b)
	}
	// Current session is kept, other sessions are revoked.
	if status, _ := e.apiBearer("GET", "/api/me", s1.Token, nil); status != http.StatusOK {
		t.Fatalf("current session after password change: got %d", status)
	}
	if status, _ := e.apiBearer("GET", "/api/me", s2.Token, nil); status != http.StatusUnauthorized {
		t.Fatalf("other session after password change: want 401 got %d", status)
	}
	if status, _, _ := e.login(map[string]any{"username": "alice", "password": "AlicePass123!"}); status != http.StatusUnauthorized {
		t.Fatalf("old password login: want 401 got %d", status)
	}
	status, s3, _ := e.login(map[string]any{"username": "alice", "password": "AlicePass456!"})
	if status != http.StatusOK {
		t.Fatalf("new password login: %d", status)
	}

	// Admin reset revokes the user's sessions and sets a new password.
	status, b = e.api("POST", "/api/users/"+alice.ID+"/password", e.adminToken, map[string]any{"password": "ResetPass789!"})
	if status != http.StatusOK || !strings.Contains(string(b), `"has_password":true`) {
		t.Fatalf("admin reset password: %d %s", status, b)
	}
	if status, _ := e.apiBearer("GET", "/api/me", s1.Token, nil); status != http.StatusUnauthorized {
		t.Fatalf("session after admin reset: want 401 got %d", status)
	}
	if status, _ := e.apiBearer("GET", "/api/me", s3.Token, nil); status != http.StatusUnauthorized {
		t.Fatalf("session after admin reset: want 401 got %d", status)
	}
	if status, _, _ := e.login(map[string]any{"username": "alice", "password": "AlicePass456!"}); status != http.StatusUnauthorized {
		t.Fatalf("pre-reset password login: want 401 got %d", status)
	}
	if status, _, _ := e.login(map[string]any{"username": "alice", "password": "ResetPass789!"}); status != http.StatusOK {
		t.Fatalf("reset password login: got %d", status)
	}
}
