package receiver

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"natproxy/internal/wire"
)

//go:embed ui.html
var uiHTML []byte

type uiState struct {
	Connected bool               `json:"connected"`
	Server    string             `json:"server"`
	Error     string             `json:"error,omitempty"`
	Services  []wire.ServiceInfo `json:"services"`
	Mappings  []MappingInfo      `json:"mappings"`
}

func (r *Receiver) serveUI(ctx context.Context) error {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/state", r.handleUIState)
	mux.HandleFunc("POST /api/mappings", r.handleUIAddMapping)
	mux.HandleFunc("DELETE /api/mappings/{id}", r.handleUIRemoveMapping)
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(uiHTML)
	})
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, req *http.Request) { w.WriteHeader(204) })

	srv := &http.Server{
		Addr:              r.cfg.UIListen,
		Handler:           r.uiGuard(mux),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
	}()
	err := srv.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// uiGuard blocks cross-site browser requests to the loopback-only console.
// The console has no login, so a malicious web page must not be able to make
// the browser POST to it (e.g. to add a mapping that listens on 0.0.0.0).
func (r *Receiver) uiGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		// Reject DNS-rebinding requests when the console was bound to loopback.
		if uiListenIsLoopback(r.cfg.UIListen) && !hostIsLoopback(req.Host) {
			http.Error(w, "forbidden: bad Host", http.StatusForbidden)
			return
		}
		if o := req.Header.Get("Origin"); o != "" {
			u, err := url.Parse(o)
			if err != nil || !strings.EqualFold(u.Host, req.Host) {
				http.Error(w, "forbidden: cross-origin request", http.StatusForbidden)
				return
			}
		}
		if req.Method != http.MethodGet && !strings.HasPrefix(strings.ToLower(req.Header.Get("Content-Type")), "application/json") {
			http.Error(w, "unsupported media type: use application/json", http.StatusUnsupportedMediaType)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, req)
	})
}

func uiListenIsLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func hostIsLoopback(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func (r *Receiver) handleUIState(w http.ResponseWriter, req *http.Request) {
	ctx, cancel := context.WithTimeout(req.Context(), 4*time.Second)
	defer cancel()
	svcs, err := r.Services(ctx)
	st := uiState{Connected: r.isConnected(), Server: r.cfg.Server, Mappings: r.MappingList()}
	if err != nil {
		st.Error = err.Error()
		st.Services = []wire.ServiceInfo{}
	} else {
		st.Services = svcs
	}
	writeUIJSON(w, http.StatusOK, st)
}

type addMappingRequest struct {
	Service string `json:"service"`
	Local   string `json:"local"`
}

func (r *Receiver) handleUIAddMapping(w http.ResponseWriter, req *http.Request) {
	var q addMappingRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, req.Body, 1<<20)).Decode(&q); err != nil {
		writeUIJSON(w, http.StatusBadRequest, map[string]string{"error": "请求体不是合法的 JSON"})
		return
	}
	mi, err := r.AddMapping(req.Context(), q.Service, q.Local)
	if err != nil {
		writeUIJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeUIJSON(w, http.StatusCreated, map[string]any{"mapping": mi})
}

func (r *Receiver) handleUIRemoveMapping(w http.ResponseWriter, req *http.Request) {
	if !r.RemoveMapping(req.PathValue("id")) {
		writeUIJSON(w, http.StatusNotFound, map[string]string{"error": "映射不存在"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeUIJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
