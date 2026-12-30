package wire

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// A tiny RFC 6455 WebSocket implementation used as an alternative transport:
// it lets natproxy run through an HTTPS reverse proxy (nginx, Cloudflare, …)
// when the server's own port is not reachable from the internet.
//
// Only what natproxy needs is implemented: binary frames, ping/pong, close.

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

const wsMaxFrame = 16 << 20

func wsAcceptKey(key string) string {
	h := sha1.New()
	_, _ = h.Write([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func headerHasToken(h, token string) bool {
	for _, p := range strings.Split(h, ",") {
		if strings.EqualFold(strings.TrimSpace(p), token) {
			return true
		}
	}
	return false
}

// DialWebSocket opens a WebSocket connection to an http(s) URL
// (e.g. https://nat.example.com/tunnel) and returns the connection as a
// byte stream.
func DialWebSocket(rawurl string, o DialOptions) (net.Conn, error) {
	u, err := url.Parse(rawurl)
	if err != nil {
		return nil, fmt.Errorf("parse url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("websocket: unsupported scheme %q", u.Scheme)
	}

	addr := u.Host
	if _, _, err := net.SplitHostPort(addr); err != nil {
		port := "80"
		if u.Scheme == "https" {
			port = "443"
		}
		addr = net.JoinHostPort(u.Hostname(), port)
	}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	d := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	var conn net.Conn
	if u.Scheme == "https" {
		cfg, err := tlsConfigFor(u.Hostname(), o)
		if err != nil {
			return nil, err
		}
		conn, err = tls.DialWithDialer(d, "tcp", addr, cfg)
		if err != nil {
			return nil, err
		}
	} else {
		conn, err = d.Dial("tcp", addr)
		if err != nil {
			return nil, err
		}
	}

	var kb [16]byte
	if _, err := rand.Read(kb[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(kb[:])
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	req := "GET " + path + " HTTP/1.1\r\n" +
		"Host: " + u.Host + "\r\n" +
		"Connection: Upgrade\r\n" +
		"Upgrade: websocket\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\n" +
		"User-Agent: natproxy/" + Version + "\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReaderSize(conn, 64*1024)
	resp, err := http.ReadResponse(br, &http.Request{Method: "GET"})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("websocket handshake: %w", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		_ = resp.Body.Close()
		_ = conn.Close()
		return nil, fmt.Errorf("websocket handshake: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	if got := resp.Header.Get("Sec-WebSocket-Accept"); got != wsAcceptKey(key) {
		_ = conn.Close()
		return nil, errors.New("websocket handshake: bad Sec-WebSocket-Accept")
	}
	return &wsConn{conn: conn, br: br, isClient: true}, nil
}

// UpgradeWebSocket turns an HTTP request into a WebSocket connection from
// the server side. The caller must then use the returned net.Conn as a
// normal byte stream (e.g. pass it to the wire control handler).
func UpgradeWebSocket(w http.ResponseWriter, r *http.Request) (net.Conn, error) {
	if !headerHasToken(r.Header.Get("Connection"), "upgrade") || !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return nil, errors.New("not a websocket upgrade request")
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		return nil, errors.New("missing Sec-WebSocket-Key")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("hijacking not supported")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", wsAcceptKey(key)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := rw.Flush(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &wsConn{conn: conn, br: rw.Reader, isClient: false}, nil
}

type wsConn struct {
	conn     net.Conn
	br       *bufio.Reader
	isClient bool
	wmu      sync.Mutex
	rbuf     []byte
}

func (c *wsConn) Read(p []byte) (int, error) {
	for {
		if len(c.rbuf) > 0 {
			n := copy(p, c.rbuf)
			c.rbuf = c.rbuf[n:]
			return n, nil
		}
		fin, op, payload, err := c.readFrame()
		if err != nil {
			return 0, err
		}
		switch op {
		case 0x8: // close
			_ = c.writeFrame(0x8, nil)
			return 0, io.EOF
		case 0x9: // ping -> pong
			_ = c.writeFrame(0xA, payload)
			continue
		case 0xA: // pong
			continue
		case 0x1, 0x2: // text / binary (we use binary)
			buf := payload
			for !fin {
				fin2, op2, p2, err := c.readFrame()
				if err != nil {
					return 0, err
				}
				if op2 == 0x9 {
					_ = c.writeFrame(0xA, p2)
					continue
				}
				if op2 == 0x8 {
					_ = c.writeFrame(0x8, nil)
					return 0, io.EOF
				}
				if op2 != 0 {
					continue
				}
				buf = append(buf, p2...)
				fin = fin2
			}
			c.rbuf = buf
		case 0x0: // stray continuation
			c.rbuf = payload
		default:
			continue
		}
	}
}

func (c *wsConn) readFrame() (fin bool, op byte, payload []byte, err error) {
	h1, err := c.br.ReadByte()
	if err != nil {
		return false, 0, nil, err
	}
	h2, err := c.br.ReadByte()
	if err != nil {
		return false, 0, nil, err
	}
	fin = h1&0x80 != 0
	op = h1 & 0x0f
	masked := h2&0x80 != 0
	n := uint64(h2 & 0x7f)
	switch n {
	case 126:
		var b [2]byte
		if _, err := io.ReadFull(c.br, b[:]); err != nil {
			return false, 0, nil, err
		}
		n = uint64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err := io.ReadFull(c.br, b[:]); err != nil {
			return false, 0, nil, err
		}
		n = binary.BigEndian.Uint64(b[:])
	}
	if n > wsMaxFrame {
		return false, 0, nil, fmt.Errorf("websocket frame too large: %d", n)
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(c.br, mask[:]); err != nil {
			return false, 0, nil, err
		}
	}
	payload = make([]byte, int(n))
	if n > 0 {
		if _, err := io.ReadFull(c.br, payload); err != nil {
			return false, 0, nil, err
		}
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return fin, op, payload, nil
}

func (c *wsConn) writeFrame(op byte, payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()

	n := len(payload)
	hdr := make([]byte, 0, 14)
	hdr = append(hdr, 0x80|op) // FIN=1
	switch {
	case n < 126:
		hdr = append(hdr, byte(n))
	case n <= 0xffff:
		hdr = append(hdr, 126, byte(n>>8), byte(n))
	default:
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		hdr = append(hdr, 127)
		hdr = append(hdr, ext[:]...)
	}
	if c.isClient {
		hdr[1] |= 0x80
		var mask [4]byte
		if _, err := rand.Read(mask[:]); err != nil {
			return err
		}
		hdr = append(hdr, mask[:]...)
		masked := make([]byte, n)
		for i := range payload {
			masked[i] = payload[i] ^ mask[i%4]
		}
		payload = masked
	}
	if _, err := c.conn.Write(hdr); err != nil {
		return err
	}
	if n > 0 {
		if _, err := c.conn.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func (c *wsConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := c.writeFrame(0x2, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *wsConn) Close() error { return c.conn.Close() }

// CloseWrite sends a WebSocket close frame: a WebSocket has no half-close,
// so this is how a finished direction lets the peer's Read see EOF.
func (c *wsConn) CloseWrite() error { return c.writeFrame(0x8, nil) }

func (c *wsConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *wsConn) RemoteAddr() net.Addr               { return c.conn.RemoteAddr() }
func (c *wsConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *wsConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *wsConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

var _ net.Conn = (*wsConn)(nil)
