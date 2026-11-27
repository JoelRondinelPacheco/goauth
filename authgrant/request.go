package authgrant

import (
	"net/url"

	"goauth/oauth2"
)

type authorizationRequest struct {
	responseType string
	clientID     string
	redirectURI  url.URL
	scope        []string
	state        string
}

func (r *authorizationRequest) ResponseType() string { return r.responseType }
func (r *authorizationRequest) ClientID() string     { return r.clientID }
func (r *authorizationRequest) RedirectURI() url.URL { return r.redirectURI }
func (r *authorizationRequest) Scope() []string      { return r.scope }
func (r *authorizationRequest) State() string        { return r.state }

type codeTokenRequest struct {
	code        string
	redirectURI url.URL
	clientID    string
}

func (r *codeTokenRequest) GrantType() string {
	return string(oauth2.GrantTypeAuthorizationCode)
}

func (r *codeTokenRequest) Code() string         { return r.code }
func (r *codeTokenRequest) RedirectURI() url.URL { return r.redirectURI }
func (r *codeTokenRequest) ClientID() string     { return r.clientID }

type resourceOwnerTokenRequest struct {
	username string
	password string
	scope    []string
}

func (r *resourceOwnerTokenRequest) GrantType() string {
	return string(oauth2.GrantTypePassword)
}

func (r *resourceOwnerTokenRequest) Username() string { return r.username }
func (r *resourceOwnerTokenRequest) Password() string { return r.password }
func (r *resourceOwnerTokenRequest) Scope() []string  { return r.scope }

type clientCredentialsTokenRequest struct {
	scope []string
}

func (r *clientCredentialsTokenRequest) GrantType() string {
	return string(oauth2.GrantTypeClientCredentials)
}

func (r *clientCredentialsTokenRequest) Scope() []string { return r.scope }

type refreshTokenTokenRequest struct {
	refreshToken string
	scope        []string
}

func (r *refreshTokenTokenRequest) GrantType() string {
	return string(oauth2.GrantTypeRefreshToken)
}

func (r *refreshTokenTokenRequest) RefreshToken() string { return r.refreshToken }
func (r *refreshTokenTokenRequest) Scope() []string      { return r.scope }

var (
	_ Request                       = (*authorizationRequest)(nil)
	_ CodeTokenRequest              = (*codeTokenRequest)(nil)
	_ ResourceOwnerTokenRequest     = (*resourceOwnerTokenRequest)(nil)
	_ ClientCredentialsTokenRequest = (*clientCredentialsTokenRequest)(nil)
	_ RefreshTokenTokenRequest      = (*refreshTokenTokenRequest)(nil)
)
