package jwtassertion

import (
	"slices"
	"unicode/utf8"

	"goauth/oauth2"
)

type GrantRequestBuilder struct {
	request grantRequest
}

func NewGrantRequestBuilder() *GrantRequestBuilder { return &GrantRequestBuilder{} }

func (b *GrantRequestBuilder) Assertion(value string) *GrantRequestBuilder {
	b.request.assertion = value
	return b
}

func (b *GrantRequestBuilder) Scope(value string) *GrantRequestBuilder {
	if !slices.Contains(b.request.scope, value) {
		b.request.scope = append(b.request.scope, value)
	}
	return b
}

func (b *GrantRequestBuilder) Scopes(values []string) *GrantRequestBuilder {
	b.request.scope = slices.Clone(values)
	return b
}

func (b *GrantRequestBuilder) Build() (GrantRequest, *oauth2.ProtocolError) {
	if err := validateAssertionParameter(b.request.assertion, "assertion"); err != nil {
		return nil, err
	}
	if err := oauth2.ValidateScopes(b.request.scope); err != nil {
		return nil, err
	}
	request := b.request
	request.scope = slices.Clone(request.scope)
	return &request, nil
}

type ClientAuthenticationBuilder struct {
	request clientAuthentication
}

func NewClientAuthenticationBuilder() *ClientAuthenticationBuilder {
	return &ClientAuthenticationBuilder{}
}

func (b *ClientAuthenticationBuilder) ClientAssertion(value string) *ClientAuthenticationBuilder {
	b.request.assertion = value
	return b
}

func (b *ClientAuthenticationBuilder) ClientID(value string) *ClientAuthenticationBuilder {
	b.request.clientID = value
	return b
}

func (b *ClientAuthenticationBuilder) Build() (ClientAuthentication, *oauth2.ProtocolError) {
	if err := validateAssertionParameter(b.request.assertion, "client_assertion"); err != nil {
		return nil, err
	}
	if !utf8.ValidString(b.request.clientID) {
		return nil, protocolError(oauth2.ErrorInvalidRequest, "client_id must be UTF-8")
	}
	request := b.request
	return &request, nil
}
