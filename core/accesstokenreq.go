package oauth2

import (
	"net/url"
	"time"
)

type AccessTokenRequest struct {
	GrantType      GrantType
	Resource       string
	Code           string
	expiresAt      time.Time
	Username       string
	Password       string
	Scope          string
	RedirectionURI url.URL
	// REQUIRED, if the "redirect_uri" parameter was included in the
	// authorization request as described in Section 4.1.1, and their
	// values MUST be identical.
	// Entonces cuando se envia una request
	// el auth server deberia poder reconstruirla?
	ClientID string

	RefreshToken  string
	TokenEndpoint url.URL
}

type AccessTokenRequestBuilder struct {
	grantType      GrantType // auth code grant, resource owner password credential, client credential grants
	code           string    // auth code grant,
	username       string    // resource owner password credential
	password       string    // resource owner password credential
	scope          string    // resource owner password credential, client credential grants
	redirectionURI url.URL   // auth code grant,
	clientID       string    // auth code grante,

	refreshToken    string // if auth server issued an refresh token
	tokenEndpoint   url.URL
	basicClientID   string
	basicSecret     string
	basicConfigured bool
}

func NewAccessTokenRequestBuilder() *AccessTokenRequestBuilder {
	return &AccessTokenRequestBuilder{}
}

func (b *AccessTokenRequestBuilder) ClientID(clientID string) *AccessTokenRequestBuilder {
	b.clientID = clientID
	return b
}

func (b *AccessTokenRequestBuilder) RedirectionURI(redirectionURI url.URL) *AccessTokenRequestBuilder {
	b.redirectionURI = redirectionURI
	return b
}
