package authserver

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"goauth/auth"
)

func Run(cfg Config) (err error) {
	var server auth.AuthorizationServer
	db, err := openDatabase(context.Background(), cfg)
	if err != nil {
		return err
	}
	defer db.Close()

	if server, err = AuthServer(); err != nil {
		return err
	}
	mux := http.NewServeMux()

	// TODO: check if auth endpoint exists
	mux.HandleFunc(
		server.AuthorizationEndpoint.URL.String(), // TODO :read path
		AuthorizationEndpointHandler(&server.AuthorizationEndpoint),
	)

	mux.HandleFunc(
		server.TokenEndpoint.URL.String(),
		TokenEndpointHandler(&server.TokenEndpoint),
	)

	if server.RegistrationEndpoint != nil {
		mux.HandleFunc(
			server.RegistrationEndpoint.URL().RawPath,
			server.RegistrationEndpoint.Handler,
		)
	}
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
