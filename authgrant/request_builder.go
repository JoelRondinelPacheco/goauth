package authgrant

import (
	"net/url"
	"slices"

	"goauth/oauth2"
)

type AuthorizationRequestBuilder struct {
	request authorizationRequest
}

func NewAuthorizationRequestBuilder() *AuthorizationRequestBuilder {
	return &AuthorizationRequestBuilder{}
}

func (b *AuthorizationRequestBuilder) ClientID(value string) *AuthorizationRequestBuilder {
	b.request.clientID = value
	return b
}

func (b *AuthorizationRequestBuilder) RedirectURI(value url.URL) *AuthorizationRequestBuilder {
	b.request.redirectURI = value
	return b
}

func (b *AuthorizationRequestBuilder) ResponseType(value string) *AuthorizationRequestBuilder {
	b.request.responseType = value
	return b
}

func (b *AuthorizationRequestBuilder) State(value string) *AuthorizationRequestBuilder {
	b.request.state = value
	return b
}

func (b *AuthorizationRequestBuilder) Scope(scope string) *AuthorizationRequestBuilder {
	if !slices.Contains(b.request.scope, scope) {
		b.request.scope = append(b.request.scope, scope)
	}
	return b
}

func (b *AuthorizationRequestBuilder) Scopes(scopes []string) *AuthorizationRequestBuilder {
	b.request.scope = slices.Clone(scopes)
	return b
}

func (b *AuthorizationRequestBuilder) AuthorizationCode() *AuthorizationRequestBuilder {
	return b.ResponseType(string(oauth2.ResponseTypeCode))
}

func (b *AuthorizationRequestBuilder) ImplicitGrant() *AuthorizationRequestBuilder {
	return b.ResponseType(string(oauth2.ResponseTypeToken))
}

func (b *AuthorizationRequestBuilder) Build() (Request, *oauth2.ProtocolError) {
	if err := oauth2.ValidateScopes(b.request.scope); err != nil {
		return nil, err
	}
	if b.request.responseType == "" {
		return nil, &oauth2.ProtocolError{Code: oauth2.ErrorInvalidRequest, Description: "missing response_type"}
	}
	if b.request.clientID == "" {
		return nil, &oauth2.ProtocolError{Code: oauth2.ErrorInvalidRequest, Description: "missing client_id"}
	}
	if err := oauth2.ValidateUTF8Strings(b.request.responseType, b.request.clientID, b.request.state); err != nil {
		return nil, err
	}
	switch oauth2.ResponseType(b.request.responseType) {
	case oauth2.ResponseTypeCode, oauth2.ResponseTypeToken:
	default:
		return nil, &oauth2.ProtocolError{Code: oauth2.ErrorUnsupportedResponseType, Description: "unsupported response_type"}
	}
	if err := validateBuilderRedirectURI(b.request.redirectURI); err != nil {
		return nil, err
	}
	request := b.request
	request.scope = slices.Clone(b.request.scope)
	return &request, nil
}

type CodeTokenRequestBuilder struct {
	request codeTokenRequest
}

func NewCodeTokenRequestBuilder() *CodeTokenRequestBuilder {
	return &CodeTokenRequestBuilder{}
}

func (b *CodeTokenRequestBuilder) Code(value string) *CodeTokenRequestBuilder {
	b.request.code = value
	return b
}

func (b *CodeTokenRequestBuilder) RedirectURI(value url.URL) *CodeTokenRequestBuilder {
	b.request.redirectURI = value
	return b
}

func (b *CodeTokenRequestBuilder) ClientID(value string) *CodeTokenRequestBuilder {
	b.request.clientID = value
	return b
}

func (b *CodeTokenRequestBuilder) Build() (CodeTokenRequest, *oauth2.ProtocolError) {
	if b.request.code == "" {
		return nil, &oauth2.ProtocolError{Code: oauth2.ErrorInvalidRequest, Description: "missing code"}
	}
	if err := oauth2.ValidateUTF8Strings(b.request.code, b.request.clientID); err != nil {
		return nil, err
	}
	if err := validateBuilderRedirectURI(b.request.redirectURI); err != nil {
		return nil, err
	}
	request := b.request
	return &request, nil
}

type ResourceOwnerTokenRequestBuilder struct {
	request resourceOwnerTokenRequest
}

func NewResourceOwnerTokenRequestBuilder() *ResourceOwnerTokenRequestBuilder {
	return &ResourceOwnerTokenRequestBuilder{}
}

func (b *ResourceOwnerTokenRequestBuilder) Username(value string) *ResourceOwnerTokenRequestBuilder {
	b.request.username = value
	return b
}

func (b *ResourceOwnerTokenRequestBuilder) Password(value string) *ResourceOwnerTokenRequestBuilder {
	b.request.password = value
	return b
}

func (b *ResourceOwnerTokenRequestBuilder) Scope(scope string) *ResourceOwnerTokenRequestBuilder {
	if !slices.Contains(b.request.scope, scope) {
		b.request.scope = append(b.request.scope, scope)
	}
	return b
}

func (b *ResourceOwnerTokenRequestBuilder) Scopes(scopes []string) *ResourceOwnerTokenRequestBuilder {
	b.request.scope = slices.Clone(scopes)
	return b
}

func (b *ResourceOwnerTokenRequestBuilder) Build() (ResourceOwnerTokenRequest, *oauth2.ProtocolError) {
	if b.request.username == "" {
		return nil, &oauth2.ProtocolError{Code: oauth2.ErrorInvalidRequest, Description: "missing username"}
	}
	if b.request.password == "" {
		return nil, &oauth2.ProtocolError{Code: oauth2.ErrorInvalidRequest, Description: "missing password"}
	}
	if err := oauth2.ValidateUTF8Strings(b.request.username, b.request.password); err != nil {
		return nil, err
	}
	if err := oauth2.ValidateScopes(b.request.scope); err != nil {
		return nil, err
	}
	request := b.request
	request.scope = slices.Clone(b.request.scope)
	return &request, nil
}

type ClientCredentialsTokenRequestBuilder struct {
	request clientCredentialsTokenRequest
}

func NewClientCredentialsTokenRequestBuilder() *ClientCredentialsTokenRequestBuilder {
	return &ClientCredentialsTokenRequestBuilder{}
}

func (b *ClientCredentialsTokenRequestBuilder) Scope(scope string) *ClientCredentialsTokenRequestBuilder {
	if !slices.Contains(b.request.scope, scope) {
		b.request.scope = append(b.request.scope, scope)
	}
	return b
}

func (b *ClientCredentialsTokenRequestBuilder) Scopes(scopes []string) *ClientCredentialsTokenRequestBuilder {
	b.request.scope = slices.Clone(scopes)
	return b
}

func (b *ClientCredentialsTokenRequestBuilder) Build() (ClientCredentialsTokenRequest, *oauth2.ProtocolError) {
	if err := oauth2.ValidateScopes(b.request.scope); err != nil {
		return nil, err
	}
	request := b.request
	request.scope = slices.Clone(b.request.scope)
	return &request, nil
}

type RefreshTokenTokenRequestBuilder struct {
	request refreshTokenTokenRequest
}

func NewRefreshTokenTokenRequestBuilder() *RefreshTokenTokenRequestBuilder {
	return &RefreshTokenTokenRequestBuilder{}
}

func (b *RefreshTokenTokenRequestBuilder) RefreshToken(value string) *RefreshTokenTokenRequestBuilder {
	b.request.refreshToken = value
	return b
}

func (b *RefreshTokenTokenRequestBuilder) Scope(scope string) *RefreshTokenTokenRequestBuilder {
	if !slices.Contains(b.request.scope, scope) {
		b.request.scope = append(b.request.scope, scope)
	}
	return b
}

func (b *RefreshTokenTokenRequestBuilder) Scopes(scopes []string) *RefreshTokenTokenRequestBuilder {
	b.request.scope = slices.Clone(scopes)
	return b
}

func (b *RefreshTokenTokenRequestBuilder) Build() (RefreshTokenTokenRequest, *oauth2.ProtocolError) {
	if b.request.refreshToken == "" {
		return nil, &oauth2.ProtocolError{Code: oauth2.ErrorInvalidRequest, Description: "missing refresh_token"}
	}
	if err := oauth2.ValidateUTF8Strings(b.request.refreshToken); err != nil {
		return nil, err
	}
	if err := oauth2.ValidateScopes(b.request.scope); err != nil {
		return nil, err
	}
	request := b.request
	request.scope = slices.Clone(b.request.scope)
	return &request, nil
}
