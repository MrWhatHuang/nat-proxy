package receiver

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"net/http"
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

	srv := &http.Server{Addr: r.cfg.UIListen, Handler: mux}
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
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
