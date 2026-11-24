package authserver

import (
	"context"
	"log/slog"
	"net/http"
	"time"
)

func Run(cfg Config) (err error) {
	db, err := openDatabase(context.Background(), cfg)
	if err != nil {
		return err
	}
	defer db.Close()

	mux := http.NewServeMux()

	mux.HandleFunc(
		"/authorize",
		AuthorizationEndpoint,
	)
	server := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	slog.Info("starting authorization server", "address", cfg.HTTPAddr)
	return server.ListenAndServe()
}
