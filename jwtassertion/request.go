package jwtassertion

import (
	"slices"

	"goauth/oauth2"
)

type grantRequest struct {
	assertion string
	scope     []string
}

func (r *grantRequest) GrantType() string { return oauth2.GrantTypeJWTBearer }
func (r *grantRequest) Assertion() string { return r.assertion }
func (r *grantRequest) Scope() []string   { return slices.Clone(r.scope) }

type clientAuthentication struct {
	assertion string
	clientID  string
}

func (r *clientAuthentication) ClientAssertionType() string {
	return oauth2.ClientAssertionTypeJWTBearer
}
func (r *clientAuthentication) ClientAssertion() string { return r.assertion }
func (r *clientAuthentication) ClientID() string        { return r.clientID }

var (
	_ GrantRequest         = (*grantRequest)(nil)
	_ ClientAuthentication = (*clientAuthentication)(nil)
)
