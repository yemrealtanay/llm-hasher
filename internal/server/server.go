package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/yemrealtanay/llm-hasher/internal/config"
	"github.com/yemrealtanay/llm-hasher/internal/requestid"
	"github.com/yemrealtanay/llm-hasher/pkg/hasher"
)

// Server is the HTTP server.
type Server struct {
	httpServer    *http.Server
	hasher        *hasher.Hasher
	logger        *slog.Logger
	maxTTL        time.Duration
	tokenizeSlots chan struct{}
}

// New creates a Server from config and a pre-built Hasher.
func New(cfg *config.Config, h *hasher.Hasher, logger *slog.Logger) *Server {
	s := &Server{hasher: h, logger: logger, maxTTL: cfg.Vault.MaxTTL, tokenizeSlots: make(chan struct{}, 4)}

	r := chi.NewRouter()
	r.Use(requestLogger(logger))
	r.NotFound(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "route not found")
	})
	r.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
	})

	r.Get("/healthz", s.handleHealthz)
	r.Get("/readyz", s.handleReadyz)

	r.Route("/v1", func(r chi.Router) {
		if cfg.Server.APIToken != "" {
			r.Use(requireBearer(cfg.Server.APIToken))
		}
		r.Post("/tokenize", s.handleTokenize)
		r.Post("/tokenize/batch", s.handleTokenizeBatch)
		r.Post("/detokenize", s.handleDetokenize)
		r.Delete("/contexts/{contextID}", s.handleDeleteContext)
	})

	s.httpServer = &http.Server{
		Addr:         fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Server.Port),
		Handler:      r,
		ReadTimeout:  cfg.Server.ReadTimeout,
		WriteTimeout: cfg.Server.WriteTimeout,
	}

	return s
}

// Start begins serving on the configured address.
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.httpServer.Addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", s.httpServer.Addr, err)
	}
	s.logger.Info("server listening", "addr", s.httpServer.Addr)
	return s.httpServer.Serve(ln)
}

// Shutdown gracefully stops the server.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.httpServer.Shutdown(ctx)
}

func requireBearer(token string) func(http.Handler) http.Handler {
	expected := sha256.Sum256([]byte(token))
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			scheme, supplied, found := strings.Cut(r.Header.Get("Authorization"), " ")
			actual := sha256.Sum256([]byte(supplied))
			if !found || !strings.EqualFold(scheme, "Bearer") || subtle.ConstantTimeCompare(actual[:], expected[:]) != 1 {
				w.Header().Set("WWW-Authenticate", "Bearer")
				writeError(w, http.StatusUnauthorized, "unauthorized", "service credentials required")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// requestLogger records server-generated metadata, including for recovered panics.
func requestLogger(log *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			requestID := rand.Text()
			ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
			ww.Header().Set(requestid.Header, requestID)
			ww.Header().Set("Cache-Control", "no-store")

			defer func() {
				if recovered := recover(); recovered != nil {
					if recovered == http.ErrAbortHandler {
						panic(recovered)
					}
					log.Error("request panicked", "request_id", requestID)
					if ww.Status() == 0 {
						writeError(ww, http.StatusInternalServerError, "internal_error", "internal error")
					} else {
						panic(http.ErrAbortHandler)
					}
				}
				duration := time.Since(start)
				log.Info("request",
					"route", chi.RouteContext(r.Context()).RoutePattern(),
					"status", ww.Status(),
					"duration", duration.String(),
					"duration_ms", duration.Milliseconds(),
					"request_id", requestID,
				)
			}()
			next.ServeHTTP(ww, r.WithContext(requestid.WithContext(r.Context(), requestID)))
		})
	}
}
