// Package authgrant todo description
package authgrant

import (
	"net/url"
	"time"
)

// Request to authorization endpoint
type Request interface {
	ResponseType() string
	ClientID() string
	RedirectURI() url.URL
	Scope() []string
	State() string
}

type CodeResponse interface {
	Code() string
	State() string
	ToResult() AuthorizationResult
}

type ImplicitResponse interface {
	AccessToken() string
	TokenType() string
	ExpiresIn() time.Duration
	Scope() []string
	State() string
	ToResult() AuthorizationResult
}

type AuthorizationResult struct {
	ResponseType string
	Parameters   url.Values
}

type CodeTokenRequest interface {
	GrantType() string
	Code() string
	RedirectURI() url.URL
	ClientID() string
}

type ResourceOwnerTokenRequest interface {
	GrantType() string
	Username() string
	Password() string
	Scope() []string
}

type ClientCredentialsTokenRequest interface {
	GrantType() string
	Scope() []string
}

type RefreshTokenTokenRequest interface {
	GrantType() string
	RefreshToken() string
	Scope() []string
}

// All acess token response (except for implicit grats) results in same response
type AccessTokenResponse interface {
	AcessToken() string
	TokenType() string
	ExpiresIn() time.Duration
	RefreshToken() string
	Scope() string
}
