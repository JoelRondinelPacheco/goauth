package oauth2

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

type AccessTokenResponse interface {
	AccessToken() string
	TokenType() string
	ExpiresIn() int
	RefreshToken() string
	Scope() []string
	State() string
}

type accessTokenResponse struct {
	AccessTokenValue  string `json:"access_token"`
	TokenTypeValue    string `json:"token_type"`
	ExpiresInValue    int    `json:"expires_in,omitempty"`
	RefreshTokenValue string `json:"refresh_token,omitempty"`
	ScopeValue        string `json:"scope,omitempty"`
	StateValue        string `json:"-"`
}

func (r *accessTokenResponse) AccessToken() string {
	return r.AccessTokenValue
}

func (r *accessTokenResponse) TokenType() string {
	return r.TokenTypeValue
}

func (r *accessTokenResponse) ExpiresIn() int {
	return r.ExpiresInValue
}

func (r *accessTokenResponse) RefreshToken() string {
	return r.RefreshTokenValue
}

func (r *accessTokenResponse) Scope() []string {
	return strings.Fields(r.ScopeValue)
}

func (r *accessTokenResponse) State() string {
	return r.StateValue
}

type AccessTokenResponseBuilder struct {
	accessToken  string
	tokenType    string
	expiresIn    int
	refreshToken string
	scope        string
	state        string
}

func NewAccessTokenResponseBuilder() *AccessTokenResponseBuilder {
	return &AccessTokenResponseBuilder{}
}

func (b *AccessTokenResponseBuilder) AccessToken(accessToken string) *AccessTokenResponseBuilder {
	b.accessToken = accessToken
	return b
}

func (b *AccessTokenResponseBuilder) TokenType(tokenType string) *AccessTokenResponseBuilder {
	b.tokenType = tokenType
	return b
}

func (b *AccessTokenResponseBuilder) ExpiresIn(expiresIn int) *AccessTokenResponseBuilder {
	b.expiresIn = expiresIn
	return b
}

func (b *AccessTokenResponseBuilder) RefreshToken(refreshToken string) *AccessTokenResponseBuilder {
	b.refreshToken = refreshToken
	return b
}

func (b *AccessTokenResponseBuilder) Scope(scope string) *AccessTokenResponseBuilder {
	b.scope = scope
	return b
}

func (b *AccessTokenResponseBuilder) State(state string) *AccessTokenResponseBuilder {
	b.state = state
	return b
}

func (b *AccessTokenResponseBuilder) Build() (AccessTokenResponse, error) {
	res := &accessTokenResponse{
		AccessTokenValue:  b.accessToken,
		TokenTypeValue:    b.tokenType,
		ExpiresInValue:    b.expiresIn,
		RefreshTokenValue: b.refreshToken,
		ScopeValue:        b.scope,
		StateValue:        b.state,
	}

	if err := res.validate(); err != nil {
		return nil, err
	}

	return res, nil
}

// Client
func DecodeAccessTokenResponse(body io.Reader) (AccessTokenResponse, error) {
	var res accessTokenResponse

	if err := json.NewDecoder(body).Decode(&res); err != nil {
		return nil, err
	}

	if err := res.validate(); err != nil {
		return nil, err
	}

	return &res, nil
}

func (r *accessTokenResponse) validate() error {
	if r.ExpiresInValue < 0 {
		return fmt.Errorf("negative expires_in")
	}

	if r.AccessTokenValue == "" {
		return fmt.Errorf("missing access token")
	}

	if r.TokenTypeValue == "" {
		return fmt.Errorf("missing token type")
	}

	return nil
}

func MarshalAccessTokenResponse(response AccessTokenResponse) ([]byte, error) {
	return json.Marshal(response)
}
