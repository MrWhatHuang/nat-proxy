package wire

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

// DialOptions are the shared dial/TLS options for client and receiver.
type DialOptions struct {
	Timeout       time.Duration
	TLS           bool
	TLSSkipVerify bool
	TLSServerName string
	TLSCAFile     string
}

// Dial connects to a natproxy server control endpoint.
func Dial(addr string, o DialOptions) (net.Conn, error) {
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	d := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	if !o.TLS {
		return d.Dial("tcp", addr)
	}
	host := ""
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	cfg, err := tlsConfigFor(host, o)
	if err != nil {
		return nil, err
	}
	return tls.DialWithDialer(d, "tcp", addr, cfg)
}

// DialServer dials a server endpoint. addr is either host:port (plain TCP, or
// TLS with DialOptions.TLS) or an http(s) URL (WebSocket upgrade tunnel,
// e.g. https://nat.example.com/tunnel).
func DialServer(addr string, o DialOptions) (net.Conn, error) {
	if strings.Contains(addr, "://") {
		return DialWebSocket(addr, o)
	}
	return Dial(addr, o)
}

func tlsConfigFor(host string, o DialOptions) (*tls.Config, error) {
	cfg := &tls.Config{InsecureSkipVerify: o.TLSSkipVerify}
	if o.TLSServerName != "" {
		cfg.ServerName = o.TLSServerName
	} else if host != "" {
		cfg.ServerName = host
	}
	if o.TLSCAFile != "" {
		pem, err := os.ReadFile(o.TLSCAFile)
		if err != nil {
			return nil, fmt.Errorf("read tls ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("tls ca file contains no certificates")
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

// LoadServerTLS builds a server side TLS config from a certificate and key.
func LoadServerTLS(certFile, keyFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load tls cert: %w", err)
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}}, nil
}
