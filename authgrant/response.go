package authgrant

import (
	"net/url"
	"strconv"
	"strings"
	"time"

	"goauth/oauth2"
)

type codeResponse struct {
	code  string
	state string
}

func (r *codeResponse) Code() string  { return r.code }
func (r *codeResponse) State() string { return r.state }
func (r *codeResponse) ToResult() AuthorizationResult {
	res := AuthorizationResult{
		Parameters:   url.Values{},
		ResponseType: string(oauth2.ResponseTypeCode),
	}
	res.Parameters.Set("code", r.code)
	// TODO only add if not empty?
	res.Parameters.Set("state", r.state)
	return res
}

var _ CodeResponse = (*codeResponse)(nil)

type implicitResponse struct {
	accessToken string
	tokenType   string
	expiresIn   time.Duration
	state       string
	scope       []string
}

func (r *implicitResponse) AccessToken() string      { return r.accessToken }
func (r *implicitResponse) TokenType() string        { return r.tokenType }
func (r *implicitResponse) ExpiresIn() time.Duration { return r.expiresIn }
func (r *implicitResponse) State() string            { return r.state }
func (r *implicitResponse) Scope() []string          { return r.scope }
func (r *implicitResponse) ToResult() AuthorizationResult {
	res := AuthorizationResult{
		Parameters:   url.Values{},
		ResponseType: string(oauth2.ResponseTypeToken),
	}
	res.Parameters.Set("access_token", r.accessToken)
	res.Parameters.Set("token_type", r.tokenType)
	res.Parameters.Set("expires_in", strconv.FormatInt(int64(r.expiresIn/time.Second), 10))
	// TODO only add if not empty?
	res.Parameters.Set("state", r.state)
	res.Parameters.Set("scope", strings.Join(r.scope, " "))
	return res
}

var _ ImplicitResponse = (*implicitResponse)(nil)

type accessTokenResponse struct {
	accessToken  string
	tokenType    string
	expiresIn    time.Duration
	refreshToken string
	scope        string
}

func (r *accessTokenResponse) AcessToken() string       { return r.accessToken }
func (r *accessTokenResponse) TokenType() string        { return r.tokenType }
func (r *accessTokenResponse) ExpiresIn() time.Duration { return r.expiresIn }
func (r *accessTokenResponse) RefreshToken() string     { return r.refreshToken }
func (r *accessTokenResponse) Scope() string            { return r.scope }

var _ AccessTokenResponse = (*accessTokenResponse)(nil)
