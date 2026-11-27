package authserver

import (
	"fmt"
	"os"

	"goauth/auth"
	"goauth/oauth2"
)

func AuthServer() (auth.AuthorizationServer, error) {
	authCodeGrant := AuthorizationCodeGrantAuthRequest{}
	implicitGrant := ImplicitGrantAuthRequest{}

	authCodeGrantToken := AuthorizationCodeGranTypeTokenHandler{}
	resOwnerCredentialsGrantToken := ResourceOwnerPasswordGranTypeTokenHandler{}

	registrationEndpoint := ClientRegistration{}

	builder := auth.NewAuthServerBuilder().
		Issuer("todo example server").
		AuthorizationEndpoint("todo valid auth endpoint").
		ResponseTypeSupported(oauth2.ResponseTypeCode, &authCodeGrant).
		ResponseTypeSupported(oauth2.ResponseTypeToken, &implicitGrant).
		GrantTypeSupported(oauth2.GrantTypeAuthorizationCode, &authCodeGrantToken).
		GrantTypeSupported(oauth2.GrantTypePassword, &resOwnerCredentialsGrantToken).
		RegistrationEndpoint(&registrationEndpoint)

	return builder.Build()
}

type Config struct {
	HTTPAddr   string
	DBAddr     string
	DBUser     string
	DBPassword string
	DBName     string
}

func ConfigFromEnv() (Config, error) {
	cfg := Config{
		HTTPAddr:   envOrDefault("AUTH_SERVER_ADDR", "127.0.0.1:8081"),
		DBAddr:     envOrDefault("DB_ADDR", "127.0.0.1:3307"),
		DBUser:     os.Getenv("DB_USER"),
		DBPassword: os.Getenv("DB_PASSWORD"),
		DBName:     os.Getenv("DB_DATABASE"),
	}
	if cfg.DBUser == "" {
		return Config{}, fmt.Errorf("DB_USER is required")
	}
	if cfg.DBName == "" {
		return Config{}, fmt.Errorf("DB_DATABASE is required")
	}
	return cfg, nil
}

func envOrDefault(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
