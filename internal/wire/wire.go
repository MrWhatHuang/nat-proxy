// Package wire defines the small newline-delimited JSON protocol shared by
// the natproxy server, client and receiver.
//
// Control connections exchange Message values, one JSON object per line.
// Data connections start with an auth Message of role "data" and then carry
// raw bytes in both directions.
package wire

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// Version is the protocol/agent version reported on auth.
const Version = "0.1.0"

// MaxMessageSize 是一条控制消息（一行 JSON）允许的最大字节数。
// 控制消息都很小；没有上限的话，未认证连接可以一直写不带换行的数据把内存打满。
const MaxMessageSize = 1 << 20 // 1 MiB

// Message is one unit of the control protocol. Only the fields relevant to
// the message Type are populated; everything else stays empty via omitempty.
type Message struct {
	Type string `json:"type"`

	// auth: client | receiver | data | device
	Role          string `json:"role,omitempty"`
	Token         string `json:"token,omitempty"`
	ClientVersion string `json:"client_version,omitempty"`

	// device registration (auth role=device) and device approval replies
	DeviceID   string `json:"device_id,omitempty"`
	MachineID  string `json:"machine_id,omitempty"`
	Hostname   string `json:"hostname,omitempty"`
	OS         string `json:"os,omitempty"`
	Arch       string `json:"arch,omitempty"`
	AppVersion string `json:"app_version,omitempty"`
	Assigned   string `json:"assigned,omitempty"` // client | receiver
	DeviceName string `json:"device_name,omitempty"`

	// auth_ok
	Service       string `json:"service,omitempty"`
	Protocol      string `json:"protocol,omitempty"`
	Target        string `json:"target,omitempty"`
	ServerVersion string `json:"server_version,omitempty"`
	KeyID         string `json:"key_id,omitempty"`

	// auth_err / open_err / stream_err
	Error string `json:"error,omitempty"`

	// dial (server -> client) / open_ok (server -> receiver) / data auth
	Stream string `json:"stream,omitempty"`
	Ticket string `json:"ticket,omitempty"`
	Side   string `json:"side,omitempty"`

	// dial_result (client -> server)
	OK *bool `json:"ok,omitempty"`

	// open (receiver -> server) / list (receiver -> server) / services reply
	Req      string        `json:"req,omitempty"`
	Services []ServiceInfo `json:"services,omitempty"`

	// ping / pong
	TS int64 `json:"ts,omitempty"`
}

// ServiceInfo is what a receiver sees for one proxy client.
type ServiceInfo struct {
	Name     string `json:"name"`
	Protocol string `json:"protocol"`
	Online   bool   `json:"online"`
	Target   string `json:"target,omitempty"`
	Note     string `json:"note,omitempty"`
	KeyID    string `json:"key_id,omitempty"`
	KeyName  string `json:"key_name,omitempty"`
}

// Bool returns a pointer to b; convenient for Message.OK.
func Bool(b bool) *bool { return &b }

// Conn wraps a net.Conn with newline-delimited JSON reading and serialised
// writes. R is the buffered reader to keep using after ReadMessage; it may
// already hold payload bytes that arrived together with the last line.
type Conn struct {
	C net.Conn
	R *bufio.Reader

	wmu sync.Mutex
}

// NewConn wraps c.
func NewConn(c net.Conn) *Conn {
	return &Conn{C: c, R: bufio.NewReaderSize(c, 64*1024)}
}

// ReadMessage reads the next JSON line. It is not safe to call concurrently.
func (c *Conn) ReadMessage() (*Message, error) {
	for {
		line, err := readLineLimited(c.R, MaxMessageSize)
		if err != nil {
			return nil, err
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var m Message
		if err := json.Unmarshal(line, &m); err != nil {
			return nil, fmt.Errorf("wire: invalid message: %w", err)
		}
		return &m, nil
	}
}

// readLineLimited reads one '\n'-terminated line without allowing the
// accumulated buffer to grow past max bytes.
func readLineLimited(r *bufio.Reader, max int) ([]byte, error) {
	var out []byte
	for {
		frag, err := r.ReadSlice('\n')
		out = append(out, frag...)
		if len(out) > max {
			return nil, fmt.Errorf("wire: control message exceeds %d bytes", max)
		}
		if err == nil {
			return out, nil
		}
		if err != bufio.ErrBufferFull {
			return nil, err
		}
	}
}

// WriteMessage writes one JSON line atomically with respect to other writers.
func (c *Conn) WriteMessage(m *Message) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	b = append(b, '\n')

	c.wmu.Lock()
	defer c.wmu.Unlock()
	_ = c.C.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err = c.C.Write(b)
	_ = c.C.SetWriteDeadline(time.Time{})
	return err
}

func (c *Conn) SetReadDeadline(t time.Time) error { return c.C.SetReadDeadline(t) }
func (c *Conn) Close() error                      { return c.C.Close() }

// RandomToken returns prefix + 24 random bytes, base64url encoded (32 chars).
func RandomToken(prefix string) string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

// RandomID returns prefix + 8 random bytes as hex.
func RandomID(prefix string) string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + hex.EncodeToString(b)
}

type closeWriter interface{ CloseWrite() error }

func closeWrite(c net.Conn) {
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
	}
}

// Pipe copies bytes in both directions between two already-handshaked
// connections until both directions finish, then closes both.
//
// ar/br are the readers that must be used for each side: after a data
// connection handshake the *wire.Conn buffered reader may already hold the
// first payload bytes.
func Pipe(a net.Conn, ar io.Reader, b net.Conn, br io.Reader) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, br)
		closeWrite(a)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, ar)
		closeWrite(b)
	}()
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}
