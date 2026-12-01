package authserver

import (
	"fmt"
	"os"
	"time"

	"goauth/auth"
	"goauth/client"
	"goauth/examples/authserver/grants"
	"goauth/examples/authserver/registration"
	"goauth/oauth2"
)

func AuthServer() (auth.AuthorizationServer, *oauth2.ProtocolError) {
	implicitGrant := grants.ImplicitAuthorizationGrant{}
	codeGrant := grants.AuthorizationCodeGrant{
		CodeLifetime: 5 * time.Minute,
	}
	passwordGrant := grants.ResourceOwnerPasswordGrant{}
	clientCredentialsGrant := grants.ClientCredentialsGrant{}
	refreshTokenGrant := grants.RefreshTokenGrant{}
	jwtBearerGrant := grants.JWTBearerGrant{}

	authentication := client.AuthenticationService{
		Clients: &ClientStore{},
		Methods: map[oauth2.TokenEndpointAuthMethod]client.Authenticator{
			oauth2.TokenEndpointAuthMethodClientSecretBasic: &BasicAuthenticator{},
		},
	}

	builder := auth.NewAuthServerBuilder().
		Issuer("https://auth.example.com").
		AuthorizationEndpoint("https://auth.example.com/authorize").
		TokenEndpoint("https://auth.example.com/token").
		ClientAuthentication(authentication).
		ResponseTypeSupported(oauth2.ResponseTypeCode, &codeGrant).
		ResponseTypeSupported(oauth2.ResponseTypeToken, &implicitGrant).
		GrantTypeSupported(oauth2.GrantTypeAuthorizationCode, &codeGrant).
		GrantTypeSupported(oauth2.GrantTypePassword, &passwordGrant).
		GrantTypeSupported(oauth2.GrantTypeClientCredentials, &clientCredentialsGrant).
		GrantTypeSupported(oauth2.GrantTypeRefreshToken, &refreshTokenGrant).
		GrantTypeSupported(oauth2.GrantTypeJWTBearer, &jwtBearerGrant).
		RegistrationEndpoint(&registration.Endpoint{})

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
