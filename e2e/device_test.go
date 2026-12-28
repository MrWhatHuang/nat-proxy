package e2e

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"natproxy/internal/wire"
)

type deviceInfo struct {
	ID         string `json:"id"`
	KeyID      string `json:"key_id"`
	MachineID  string `json:"machine_id"`
	Hostname   string `json:"hostname"`
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	AppVersion string `json:"app_version"`
	Role       string `json:"role"`
	Status     string `json:"status"`
	KeyName    string `json:"key_name"`
	OwnerName  string `json:"owner_name"`
	Online     bool   `json:"online"`
}

func (e *env) listDevices() []deviceInfo {
	e.t.Helper()
	status, b := e.api("GET", "/api/devices", e.adminToken, nil)
	if status != http.StatusOK {
		e.t.Fatalf("listDevices: %d %s", status, b)
	}
	var r struct {
		Devices []deviceInfo `json:"devices"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		e.t.Fatal(err)
	}
	return r.Devices
}

// registerDevice performs one device registration round-trip and returns the
// server's reply message.
func (e *env) registerDevice(keyToken, machineID, hostname string) *wire.Message {
	e.t.Helper()
	nc, err := wire.Dial(e.control, wire.DialOptions{Timeout: 2 * time.Second})
	if err != nil {
		e.t.Fatal(err)
	}
	defer nc.Close()
	conn := wire.NewConn(nc)
	if err := conn.WriteMessage(&wire.Message{
		Type: "auth", Role: "device", Token: keyToken,
		MachineID: machineID, Hostname: hostname, OS: "linux", Arch: "amd64", AppVersion: "0.1.0",
	}); err != nil {
		e.t.Fatal(err)
	}
	_ = nc.SetReadDeadline(time.Now().Add(3 * time.Second))
	m, err := conn.ReadMessage()
	if err != nil {
		e.t.Fatalf("registerDevice read: %v", err)
	}
	return m
}

// connectRole attempts a control connection as client/receiver for a device and
// returns the first reply type.
func (e *env) connectRole(role, token, machineID string) string {
	e.t.Helper()
	nc, err := wire.Dial(e.control, wire.DialOptions{Timeout: 2 * time.Second})
	if err != nil {
		e.t.Fatal(err)
	}
	defer nc.Close()
	conn := wire.NewConn(nc)
	if err := conn.WriteMessage(&wire.Message{Type: "auth", Role: role, Token: token, MachineID: machineID}); err != nil {
		e.t.Fatal(err)
	}
	_ = nc.SetReadDeadline(time.Now().Add(3 * time.Second))
	m, err := conn.ReadMessage()
	if err != nil {
		e.t.Fatalf("connectRole %s read: %v", role, err)
	}
	return m.Type
}

func TestDeviceApprovalFlow(t *testing.T) {
	e := newEnv(t)
	key := e.createKey("dev-key", svcSpec{Name: "dev-svc", Protocol: "tcp", TargetHost: "127.0.0.1", TargetPort: 22})

	// 1) First registration is pending.
	m := e.registerDevice(key.Token, "machine-abc", "workstation")
	if m.Type != "device_pending" || m.DeviceID == "" {
		t.Fatalf("first register: got %q id=%q, want device_pending", m.Type, m.DeviceID)
	}
	devices := e.listDevices()
	if len(devices) != 1 || devices[0].Status != "pending" || devices[0].MachineID != "machine-abc" {
		t.Fatalf("device list after register: %+v", devices)
	}
	if devices[0].Hostname != "workstation" || devices[0].KeyName != "dev-key" {
		t.Fatalf("device metadata: %+v", devices[0])
	}
	devID := devices[0].ID

	// 2) A pending device cannot connect as client or receiver.
	if got := e.connectRole("client", key.Token, "machine-abc"); got != "device_pending" {
		t.Fatalf("pending device as client: got %q want device_pending", got)
	}
	if got := e.connectRole("receiver", key.Token, "machine-abc"); got != "device_pending" {
		t.Fatalf("pending device as receiver: got %q want device_pending", got)
	}

	// 3) Re-registration stays pending (same device row).
	m = e.registerDevice(key.Token, "machine-abc", "workstation")
	if m.Type != "device_pending" || m.DeviceID != devID {
		t.Fatalf("re-register: got %q id=%q want pending id=%q", m.Type, m.DeviceID, devID)
	}
	if n := len(e.listDevices()); n != 1 {
		t.Fatalf("re-register should not create a new device, got %d", n)
	}

	// 4) Approve as client (sender).
	status, b := e.api("POST", "/api/devices/"+devID+"/approve", e.adminToken, map[string]any{"role": "client"})
	if status != http.StatusOK {
		t.Fatalf("approve client: %d %s", status, b)
	}
	// Registration now reports approved with the assigned role.
	m = e.registerDevice(key.Token, "machine-abc", "workstation")
	if m.Type != "device_approved" || m.Assigned != "client" {
		t.Fatalf("register after approve: got %q assigned=%q", m.Type, m.Assigned)
	}
	// The device may now connect as client.
	if got := e.connectRole("client", key.Token, "machine-abc"); got != "auth_ok" {
		t.Fatalf("approved client connect: got %q want auth_ok", got)
	}
	// But not as receiver (role mismatch).
	if got := e.connectRole("receiver", key.Token, "machine-abc"); got != "auth_err" {
		t.Fatalf("client device as receiver: got %q want auth_err", got)
	}

	// 5) Change role to receiver: now receiver works, client is rejected.
	status, b = e.api("POST", "/api/devices/"+devID+"/approve", e.adminToken, map[string]any{"role": "receiver"})
	if status != http.StatusOK {
		t.Fatalf("approve receiver: %d %s", status, b)
	}
	if got := e.connectRole("receiver", key.Token, "machine-abc"); got != "auth_ok" {
		t.Fatalf("approved receiver connect: got %q want auth_ok", got)
	}
	if got := e.connectRole("client", key.Token, "machine-abc"); got != "auth_err" {
		t.Fatalf("receiver device as client: got %q want auth_err", got)
	}

	// 6) Deny: registration reports denied and connections are refused.
	status, b = e.api("POST", "/api/devices/"+devID+"/deny", e.adminToken, map[string]any{})
	if status != http.StatusOK {
		t.Fatalf("deny: %d %s", status, b)
	}
	m = e.registerDevice(key.Token, "machine-abc", "workstation")
	if m.Type != "device_denied" {
		t.Fatalf("register after deny: got %q want device_denied", m.Type)
	}
	if got := e.connectRole("receiver", key.Token, "machine-abc"); got != "auth_err" {
		t.Fatalf("denied device connect: got %q want auth_err", got)
	}

	// 7) Delete removes the device row.
	status, _ = e.api("DELETE", "/api/devices/"+devID, e.adminToken, nil)
	if status != http.StatusNoContent {
		t.Fatalf("delete device: got %d", status)
	}
	if n := len(e.listDevices()); n != 0 {
		t.Fatalf("device not deleted, %d remain", n)
	}
}

func TestDeviceTenantIsolation(t *testing.T) {
	e := newEnv(t)
	alice := e.createUser("alice", "AlicePass123!", "user")
	status, aliceSession, _ := e.login(map[string]any{"username": "alice", "password": "AlicePass123!"})
	if status != http.StatusOK {
		t.Fatalf("alice login: %d", status)
	}

	// Alice creates her own key and registers a device with it.
	status, b := e.apiBearer("POST", "/api/keys", aliceSession.Token, map[string]any{"name": "alice-key"})
	if status != http.StatusCreated {
		t.Fatalf("alice create key: %d %s", status, b)
	}
	var kr struct {
		Key keyInfo `json:"key"`
	}
	_ = json.Unmarshal(b, &kr)
	aliceKey := kr.Key

	m := e.registerDevice(aliceKey.Token, "alice-machine", "alice-pc")
	if m.Type != "device_pending" {
		t.Fatalf("alice device register: %q", m.Type)
	}

	// Admin key + device.
	adminKey := e.createKey("admin-key")
	e.registerDevice(adminKey.Token, "admin-machine", "admin-pc")

	// Admin sees both devices.
	if n := len(e.listDevices()); n != 2 {
		t.Fatalf("admin should see 2 devices, got %d", n)
	}
	// Alice sees only her own device.
	status, b = e.apiBearer("GET", "/api/devices", aliceSession.Token, nil)
	if status != http.StatusOK {
		t.Fatalf("alice list devices: %d", status)
	}
	var ar struct {
		Devices []deviceInfo `json:"devices"`
	}
	_ = json.Unmarshal(b, &ar)
	if len(ar.Devices) != 1 || ar.Devices[0].MachineID != "alice-machine" {
		t.Fatalf("alice device isolation: %+v", ar.Devices)
	}

	// Alice cannot approve a device that does not belong to her.
	var adminDevID string
	for _, d := range e.listDevices() {
		if d.MachineID == "admin-machine" {
			adminDevID = d.ID
		}
	}
	if status, _ := e.apiBearer("POST", "/api/devices/"+adminDevID+"/approve", aliceSession.Token, map[string]any{"role": "client"}); status != http.StatusNotFound {
		t.Fatalf("alice approving admin device: want 404 got %d", status)
	}
	_ = alice
}

func TestDeviceDeletedWithKey(t *testing.T) {
	e := newEnv(t)
	key := e.createKey("temp-key")
	e.registerDevice(key.Token, "m1", "h1")
	if n := len(e.listDevices()); n != 1 {
		t.Fatalf("want 1 device, got %d", n)
	}
	if status, _ := e.api("DELETE", "/api/keys/"+key.ID, e.adminToken, nil); status != http.StatusNoContent {
		t.Fatalf("delete key: got %d", status)
	}
	if n := len(e.listDevices()); n != 0 {
		t.Fatalf("devices should be removed with the key, got %d", n)
	}
}

func TestDeviceKickIsOneShot(t *testing.T) {
	e := newEnv(t)
	key := e.createKey("kick-key")
	e.registerDevice(key.Token, "machine-kick", "kickbox")
	devs := e.listDevices()
	if len(devs) != 1 {
		t.Fatalf("want 1 device, got %d", len(devs))
	}
	if status, b := e.api("POST", "/api/devices/"+devs[0].ID+"/approve", e.adminToken, map[string]any{"role": "client"}); status != http.StatusOK {
		t.Fatalf("approve: %d %s", status, b)
	}

	// Open a live client session for the approved device.
	nc, err := wire.Dial(e.control, wire.DialOptions{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	conn := wire.NewConn(nc)
	if err := conn.WriteMessage(&wire.Message{Type: "auth", Role: "client", Token: key.Token, MachineID: "machine-kick"}); err != nil {
		t.Fatal(err)
	}
	_ = nc.SetReadDeadline(time.Now().Add(3 * time.Second))
	if m, err := conn.ReadMessage(); err != nil || m.Type != "auth_ok" {
		t.Fatalf("client connect: %v %+v", err, m)
	}

	// Admin "下线": the live connection must be disconnected.
	if status, b := e.api("POST", "/api/devices/kick", e.adminToken, map[string]any{"role": "client", "id": key.ID}); status != http.StatusOK {
		t.Fatalf("kick: %d %s", status, b)
	}
	waitFor(t, 3*time.Second, "device offline after kick", func() bool { return !e.listDevices()[0].Online })

	// The kick must be one-shot: the client is allowed to reconnect afterwards.
	if got := e.connectRole("client", key.Token, "machine-kick"); got != "auth_ok" {
		t.Fatalf("reconnect after kick: got %q want auth_ok", got)
	}
}

func TestSameKeyDevicesApprovedIndependently(t *testing.T) {
	e := newEnv(t)
	key := e.createKey("shared-key")
	for _, m := range []string{"m1", "m2", "m3"} {
		e.registerDevice(key.Token, m, m)
	}
	devs := e.listDevices()
	if len(devs) != 3 {
		t.Fatalf("want 3 device records, got %d", len(devs))
	}
	byMachine := map[string]deviceInfo{}
	for _, d := range devs {
		byMachine[d.MachineID] = d
	}
	if byMachine["m1"].Status != "pending" || byMachine["m2"].Status != "pending" || byMachine["m3"].Status != "pending" {
		t.Fatalf("new machines should all be pending: %+v", devs)
	}

	// Approve m1 as sender only: m2 must still be pending, not inherit m1's role.
	if status, b := e.api("POST", "/api/devices/"+byMachine["m1"].ID+"/approve", e.adminToken, map[string]any{"role": "client"}); status != http.StatusOK {
		t.Fatalf("approve m1: %d %s", status, b)
	}
	if got := e.connectRole("client", key.Token, "m1"); got != "auth_ok" {
		t.Fatalf("m1 as client: got %q want auth_ok", got)
	}
	if got := e.connectRole("client", key.Token, "m2"); got != "device_pending" {
		t.Fatalf("m2 must not inherit m1 approval: got %q want device_pending", got)
	}

	// Multiple receivers for the same key are allowed to be online at once.
	for _, m := range []string{"m2", "m3"} {
		if status, b := e.api("POST", "/api/devices/"+byMachine[m].ID+"/approve", e.adminToken, map[string]any{"role": "receiver"}); status != http.StatusOK {
			t.Fatalf("approve %s: %d %s", m, status, b)
		}
	}
	openReceiver := func(machine string) *wire.Conn {
		nc, err := wire.Dial(e.control, wire.DialOptions{Timeout: 2 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		conn := wire.NewConn(nc)
		if err := conn.WriteMessage(&wire.Message{Type: "auth", Role: "receiver", Token: key.Token, MachineID: machine}); err != nil {
			t.Fatal(err)
		}
		_ = nc.SetReadDeadline(time.Now().Add(3 * time.Second))
		m, err := conn.ReadMessage()
		if err != nil || m.Type != "auth_ok" {
			t.Fatalf("receiver %s connect: %v %+v", machine, err, m)
		}
		return conn
	}
	r2 := openReceiver("m2")
	defer r2.Close()
	r3 := openReceiver("m3")
	defer r3.Close()
	// Both connections are still open at this point (r2 was not closed when r3 connected).
	// They must be attributed to their own device records: no phantom "rcv_"
	// online rows, and both device rows show online.
	devs = e.listDevices()
	if len(devs) != 3 {
		t.Fatalf("want 3 device rows (no phantom receiver rows), got %d: %+v", len(devs), devs)
	}
	for _, d := range devs {
		if d.MachineID == "m2" || d.MachineID == "m3" {
			if !d.Online {
				t.Fatalf("receiver %s should be online: %+v", d.MachineID, d)
			}
		}
	}
	if got := e.connectRole("receiver", key.Token, "m1"); got != "auth_err" {
		t.Fatalf("client-role m1 as receiver: got %q want auth_err", got)
	}
}
