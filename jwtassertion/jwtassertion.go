package jwtassertion

import (
	"time"

	oauth2jwt "goauth/jwt"
	"goauth/oauth2"
)

type JWTHeader = oauth2jwt.JWTHeader

type JWTClaims interface {
	Issuer() string
	Subject() string
	Audience() []string
	ExpiresAt() time.Time
	NotBefore() time.Time
	IssuedAt() time.Time
	JWTID() string
}

// TODO move to authgrant package?
type GrantRequest interface {
	GrantType() string
	Assertion() string
	Scope() []string
}

type ClientAuthentication interface {
	ClientAssertionType() string
	ClientAssertion() string
	ClientID() string
}

type VerifyFunc func(assertion string, allowedAlgorithms []string) (JWTClaims, JWTHeader, *oauth2.ProtocolError)

type ValidationCtx struct {
	Issuer               string
	Audience             string
	AllowedAlgorithms    []string
	Verify               VerifyFunc
	Leeway               time.Duration
	MaxRemainingLifetime time.Duration
	MaxAge               time.Duration
	Now                  func() time.Time
}

type ClientValidationCtx struct {
	ValidationCtx
	ClientID string
}
