package authgrant

import (
	"slices"
	"strings"
	"time"
)

type CodeResponseBuilder struct {
	response codeResponse
}

func NewCodeResponseBuilder() *CodeResponseBuilder {
	return &CodeResponseBuilder{}
}

func (b *CodeResponseBuilder) Code(value string) *CodeResponseBuilder {
	b.response.code = value
	return b
}

func (b *CodeResponseBuilder) State(value string) *CodeResponseBuilder {
	b.response.state = value
	return b
}

func (b *CodeResponseBuilder) Build() (CodeResponse, error) {
	if b.response.code == "" {
		return nil, buildError(ErrorInvalidRequest, "missing code")
	}
	if err := validateBuilderStrings(b.response.code, b.response.state); err != nil {
		return nil, err
	}
	response := b.response
	return &response, nil
}

type ImplicitResponseBuilder struct {
	response implicitResponse
}

func NewImplicitResponseBuilder() *ImplicitResponseBuilder {
	return &ImplicitResponseBuilder{}
}

func (b *ImplicitResponseBuilder) AccessToken(value string) *ImplicitResponseBuilder {
	b.response.accessToken = value
	return b
}

func (b *ImplicitResponseBuilder) TokenType(value string) *ImplicitResponseBuilder {
	b.response.tokenType = value
	return b
}

func (b *ImplicitResponseBuilder) ExpiresIn(value time.Duration) *ImplicitResponseBuilder {
	b.response.expiresIn = value
	return b
}

func (b *ImplicitResponseBuilder) State(value string) *ImplicitResponseBuilder {
	b.response.state = value
	return b
}

func (b *ImplicitResponseBuilder) Scope(scope string) *ImplicitResponseBuilder {
	if !slices.Contains(b.response.scope, scope) {
		b.response.scope = append(b.response.scope, scope)
	}
	return b
}

func (b *ImplicitResponseBuilder) Scopes(scopes []string) *ImplicitResponseBuilder {
	b.response.scope = slices.Clone(scopes)
	return b
}

func (b *ImplicitResponseBuilder) Build() (ImplicitResponse, error) {
	if b.response.accessToken == "" {
		return nil, buildError(ErrorInvalidRequest, "missing access_token")
	}
	if b.response.tokenType == "" {
		return nil, buildError(ErrorInvalidRequest, "missing token_type")
	}
	if err := validateBuilderStrings(b.response.accessToken, b.response.tokenType, b.response.state); err != nil {
		return nil, err
	}
	if b.response.expiresIn < 0 {
		return nil, buildError(ErrorInvalidRequest, "negative expires_in")
	}
	if err := validateBuilderScopes(b.response.scope); err != nil {
		return nil, err
	}
	response := b.response
	response.scope = slices.Clone(b.response.scope)
	return &response, nil
}

type AccessTokenResponseBuilder struct {
	response accessTokenResponse
}

func NewAccessTokenResponseBuilder() *AccessTokenResponseBuilder {
	return &AccessTokenResponseBuilder{}
}

func (b *AccessTokenResponseBuilder) AccessToken(value string) *AccessTokenResponseBuilder {
	b.response.accessToken = value
	return b
}

func (b *AccessTokenResponseBuilder) TokenType(value string) *AccessTokenResponseBuilder {
	b.response.tokenType = value
	return b
}

func (b *AccessTokenResponseBuilder) ExpiresIn(value time.Duration) *AccessTokenResponseBuilder {
	b.response.expiresIn = value
	return b
}

func (b *AccessTokenResponseBuilder) RefreshToken(value string) *AccessTokenResponseBuilder {
	b.response.refreshToken = value
	return b
}

func (b *AccessTokenResponseBuilder) Scope(value string) *AccessTokenResponseBuilder {
	b.response.scope = value
	return b
}

func (b *AccessTokenResponseBuilder) Build() (AccessTokenResponse, error) {
	if b.response.accessToken == "" {
		return nil, buildError(ErrorInvalidRequest, "missing access_token")
	}
	if b.response.tokenType == "" {
		return nil, buildError(ErrorInvalidRequest, "missing token_type")
	}
	if err := validateBuilderStrings(b.response.accessToken, b.response.tokenType, b.response.refreshToken); err != nil {
		return nil, err
	}
	if b.response.expiresIn < 0 {
		return nil, buildError(ErrorInvalidRequest, "negative expires_in")
	}
	if b.response.scope != "" {
		if err := validateBuilderScopes(strings.Split(b.response.scope, " ")); err != nil {
			return nil, err
		}
	}
	response := b.response
	return &response, nil
}
