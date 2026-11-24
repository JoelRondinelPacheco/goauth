package oauth2

import (
	"fmt"
	"net/url"
	"time"
)

// TODO make const
var AccessTokenRequestParameters = []string{"grant_type", "code", "client_id", "client_secret", "redirect_uri", "scope", "username", "password", "refresh_token", "resource"}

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

	RefreshToken string
}

type AccessTokenRequestBuilder struct {
	grantType      GrantType // auth code grant, resource owner password credential, client credential grants
	code           string    // auth code grant,
	username       string    // resource owner password credential
	password       string    // resource owner password credential
	scope          string    // resource owner password credential, client credential grants
	redirectionURI url.URL   // auth code grant,
	clientID       string    // auth code grante,

	refreshToken string // if auth server issued an refresh token
	resource     string
}

func NewAccessTokenRequestBuilder() *AccessTokenRequestBuilder {
	return &AccessTokenRequestBuilder{}
}

func (b *AccessTokenRequestBuilder) GrantType(grantType GrantType) *AccessTokenRequestBuilder {
	b.grantType = grantType
	return b
}

func (b *AccessTokenRequestBuilder) Code(code string) *AccessTokenRequestBuilder {
	b.code = code
	return b
}

func (b *AccessTokenRequestBuilder) Username(username string) *AccessTokenRequestBuilder {
	b.username = username
	return b
}

func (b *AccessTokenRequestBuilder) Password(password string) *AccessTokenRequestBuilder {
	b.password = password
	return b
}

func (b *AccessTokenRequestBuilder) Scope(scope string) *AccessTokenRequestBuilder {
	b.scope = scope
	return b
}

func (b *AccessTokenRequestBuilder) RedirectionURI(redirectionURI url.URL) *AccessTokenRequestBuilder {
	b.redirectionURI = redirectionURI
	return b
}

func (b *AccessTokenRequestBuilder) ClientID(clientID string) *AccessTokenRequestBuilder {
	b.clientID = clientID
	return b
}

func (b *AccessTokenRequestBuilder) RefreshToken(refreshToken string) *AccessTokenRequestBuilder {
	b.refreshToken = refreshToken
	return b
}

func (b *AccessTokenRequestBuilder) Resource(resource string) *AccessTokenRequestBuilder {
	b.resource = resource
	return b
}

func (b *AccessTokenRequestBuilder) BuildFromRequest() (AccessTokenRequest, error) {
	switch b.grantType {
	case GrantTypeAuthorizationCode:
		return b.buildForAuthTokenGrant()
	case GrantTypePassword:
		return b.buildForResourceOwnerPasswordCredentialsGrant()
	case GrantTypeClientCredentials:
		return b.buildForClientCredentials()
	case GrantTypeRefreshToken:
		// TODO: add refresh token builder
		if b.refreshToken == "" {
			return AccessTokenRequest{}, fmt.Errorf("missing refresh token")
		}
		return AccessTokenRequest{GrantType: b.grantType, RefreshToken: b.refreshToken, Scope: b.scope, ClientID: b.clientID}, nil
	default:
		err := ProtocolErrorCode("unsupported_grant_type")
		return AccessTokenRequest{}, err
	}
}

func (b *AccessTokenRequestBuilder) buildForAuthTokenGrant() (AccessTokenRequest, error) {
	tokenReq := AccessTokenRequest{}
	var err error
	if b.grantType != GrantTypeAuthorizationCode {
		err = fmt.Errorf("invalid grant type")
		return tokenReq, err
	}
	if b.code == "" {
		err = fmt.Errorf("missing code")
		return tokenReq, err
	}

	tokenReq.GrantType = b.grantType
	tokenReq.Code = b.code
	tokenReq.RedirectionURI = b.redirectionURI
	tokenReq.ClientID = b.clientID

	return tokenReq, nil
}

func (b *AccessTokenRequestBuilder) buildForResourceOwnerPasswordCredentialsGrant() (AccessTokenRequest, error) {
	tokenReq := AccessTokenRequest{}
	var err error
	if b.grantType != GrantTypePassword {
		err = fmt.Errorf("invalid grant type")
		return tokenReq, err
	}
	if b.username == "" {
		err = fmt.Errorf("missing username")
		return tokenReq, err
	}
	if b.password == "" {
		err = fmt.Errorf("missing passowrd")
		return tokenReq, err
	}

	tokenReq.GrantType = b.grantType
	tokenReq.Username = b.username
	tokenReq.Password = b.password
	tokenReq.Scope = b.scope
	tokenReq.ClientID = b.clientID

	return tokenReq, nil
}

func (b *AccessTokenRequestBuilder) buildForClientCredentials() (AccessTokenRequest, error) {
	tokenReq := AccessTokenRequest{}
	var err error

	if b.grantType != GrantTypeClientCredentials {
		err = fmt.Errorf("invalid grant type")
		return tokenReq, err
	}

	tokenReq.GrantType = b.grantType
	tokenReq.Scope = b.scope
	tokenReq.ClientID = b.clientID
	return tokenReq, nil
}
