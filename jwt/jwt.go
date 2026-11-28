// Package oauth2jwt todo package description
package oauth2jwt

import (
	"errors"
	"time"
)

type JWTHeader interface {
	Type() string
	Algoritm() string
}

type JWTClaims interface {
	Issuer() string
	ExpiresAt() time.Time
	Audience() string
	Subject() string
	ClientID() string
	IssuedAt() time.Time
	JWTID() string
	// rfc9068 2.2.1
	AuthTime() string
	// acr
	AuthenticationContextClassReference() string
	// amr
	AuthenticationMethodsReference() []string

	// rfc9068 2.2.2
	// Any additional identity attribute whose semantic is well described
	// by an entry in the "JSON Web Token (JWT)" IANA registry introduced
	// in [RFC7519] SHOULD be encoded using the corresponding claim name,

	// Authorization servers MAY return arbitrary attributes not defined
	// in any existing specification, as long as the corresponding claim
	// names are collision resistant or the access tokens are meant to be
	// used only within a private subsystem.
	// Please refer to Sections 4.2 and 4.3 of [RFC7519] for details.
	Extra(key string) string

	// rfc9068 2.2.3
	Scope() []string // depends if the auth request includes scope
	// rfc9068 2.2.3.1
	// TODO check if arr is ok
	Groups() []string
	Roles() []string
	Entitlements() []string

	// rfc7523
	NotBefore() time.Time // may
}

// TODO
// Extensibility,
// { name, required, omitIfEmtpy }
// .. use in builder to verify extra params

// TODO decoder -> used by client, auth and resource server
// TODO: builder -> used by auth

// rfc9068 4
// Resource servers receiving a JWT access token MUST validate it in the
// following manner.
type JWTValidationCtx struct {
	// Token data
	Type      string    // typ header
	Issuer    string    // iss claim
	Audience  string    // aud
	Algoritm  string    // alg header
	ExpiresAt time.Time // exp claim
	// !!!!
	// If the JWT access token includes authorization claims as described
	// in Section 2.2.3, the resource server SHOULD use them in combination
	// with any other contextual information available to determine whether
	// the current call should be authorized or rejected.
	// Details about how a resource server performs those checks is beyond
	// the scope of this profile specification.
	Scope        []string
	Roles        []string
	Entitlements []string

	// server data
	AuthServerIssuer string        // typically obtained during discovery
	ResourceServer   string        // compare with aud
	Leeway           time.Duration // 0 if not used?
	// how to manage if is encrypted?
}

func (ctx JWTValidationCtx) CoreValidation() (err error) {
	err = errors.New("invalid_token")
	if ctx.Type != "at+jwt" && ctx.Type != "application/at+jwt" {
		return
	}

	// TODO check what validations can be perform in core
	return errors.New("TODO implement")
}
