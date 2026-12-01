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

	server, protocolErr := AuthServer()
	if protocolErr != nil {
		return protocolErr
	}
	mux := http.NewServeMux()

	// TODO: check if auth endpoint exists
	mux.HandleFunc(
		server.AuthorizationEndpoint.URL.Path,
		AuthorizationEndpointHandler(&server.AuthorizationEndpoint),
	)

	mux.HandleFunc(
		server.TokenEndpoint.URL.Path,
		TokenEndpointHandler(&server),
	)
	mux.HandleFunc(
		server.RegistrationEndpoint.URL().Path,
		server.RegistrationEndpoint.Handler,
	)

	httpServer := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	slog.Info("starting authorization server", "address", cfg.HTTPAddr)
	return httpServer.ListenAndServe()
}
