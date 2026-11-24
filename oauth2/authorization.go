package oauth2

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
)

type AuthRequest struct {
	ClientID     string
	RedirectURI  url.URL
	ResponseType ResponseType
	Scope        []string
	State        string
}

type AuthRequestBuilder struct {
	clientID        string
	redirectURI     url.URL
	responseType    string
	scope           []string
	state           string
	scopesSupported string // space separated
}

func NewAuthRequestBuilder() *AuthRequestBuilder {
	return &AuthRequestBuilder{}
}

func (b *AuthRequestBuilder) ClientID(clientID string) *AuthRequestBuilder {
	b.clientID = clientID
	return b
}

func (b *AuthRequestBuilder) ResponseType(responseType string) *AuthRequestBuilder {
	b.responseType = responseType
	return b
}

func (b *AuthRequestBuilder) RedirectURI(uri url.URL) *AuthRequestBuilder {
	b.redirectURI = uri
	return b
}

func (b *AuthRequestBuilder) AuthorizationCode() *AuthRequestBuilder {
	b.responseType = "code"
	return b
}

func (b *AuthRequestBuilder) ImplicitGrant() *AuthRequestBuilder {
	b.responseType = "token"
	return b
}

func (b *AuthRequestBuilder) Scope(scope string) *AuthRequestBuilder {
	if !slices.Contains(b.scope, scope) {
		b.scope = append(b.scope, scope)
	}
	return b
}

func (b *AuthRequestBuilder) Scopes(scopes []string) *AuthRequestBuilder {
	b.scope = scopes
	return b
}

func (b *AuthRequestBuilder) State(state string) *AuthRequestBuilder {
	b.state = state
	return b
}

func (b *AuthRequestBuilder) Build() (r AuthRequest, err error) {
	var responseType ResponseType
	if responseType, err = ParseResponseType(b.responseType); err != nil {
		return
	}
	if b.clientID == "" {
		err = fmt.Errorf("missing client id")
		return
	}

	if b.redirectURI.String() != "" {
		if err = ValidateRedirectURI(b.redirectURI); err != nil {
			return
		}
	}
	r.ResponseType = responseType
	r.ClientID = b.clientID
	r.RedirectURI = b.redirectURI
	r.Scope = b.scope
	r.State = b.state
	err = nil
	return
}

type AuthorizationResponse interface {
	ClientID() string
	RedirectionURI() url.URL
	ResponseType() ResponseType
	Scope() string
	State() string
	Code() string
	Token() string
	TokenType() string
	ExpiresIn() int
}

type authorizationResponse struct {
	clientID       string
	redirectionURI url.URL
	responseType   ResponseType
	scope          string
	state          string
	code           string
	token          string
	tokenType      string
	expiresIn      int
}

func (r *authorizationResponse) ClientID() string {
	return r.clientID
}

func (r *authorizationResponse) RedirectionURI() url.URL {
	return r.redirectionURI
}

func (r *authorizationResponse) ResponseType() ResponseType {
	return r.responseType
}

func (r *authorizationResponse) Scope() string {
	return r.scope
}

func (r *authorizationResponse) State() string {
	return r.state
}

func (r *authorizationResponse) Code() string {
	return r.code
}

func (r *authorizationResponse) Token() string {
	return r.token
}

func (r *authorizationResponse) TokenType() string {
	return r.tokenType
}

func (r *authorizationResponse) ExpiresIn() int {
	return r.expiresIn
}

type AuthResponseBuilder struct {
	clientID       string
	redirectionURI url.URL
	responseType   ResponseType
	scope          string
	state          string
	code           string
	token          string
	tokenType      string
	expiresIn      int
}

func NewAuthResponseBuilder() *AuthResponseBuilder {
	return &AuthResponseBuilder{}
}

func (b *AuthResponseBuilder) ClientID(clientID string) *AuthResponseBuilder {
	b.clientID = clientID
	return b
}

func (b *AuthResponseBuilder) RedirectionURI(uri url.URL) *AuthResponseBuilder {
	b.redirectionURI = uri
	return b
}

func (b *AuthResponseBuilder) ResponseType(responseType ResponseType) *AuthResponseBuilder {
	b.responseType = responseType
	return b
}

func (b *AuthResponseBuilder) Scope(scope string) *AuthResponseBuilder {
	b.scope = scope
	return b
}

func (b *AuthResponseBuilder) State(state string) *AuthResponseBuilder {
	b.state = state
	return b
}

func (b *AuthResponseBuilder) Code(code string) *AuthResponseBuilder {
	b.code = code
	return b
}

func (b *AuthResponseBuilder) Token(token string) *AuthResponseBuilder {
	b.token = token
	return b
}

func (b *AuthResponseBuilder) TokenType(tokenType string) *AuthResponseBuilder {
	b.tokenType = tokenType
	return b
}

func (b *AuthResponseBuilder) ExpiresIn(expiresIn int) *AuthResponseBuilder {
	b.expiresIn = expiresIn
	return b
}

// TODO: move to auth server?
func (b *AuthResponseBuilder) Build() (AuthorizationResponse, error) {
	if err := ValidateRedirectURI(b.redirectionURI); err != nil {
		return nil, err
	}

	params, err := b.buildResponseParams()
	if err != nil {
		return nil, err
	}

	redirectionURI, err := b.buildRedirectionURI(params)
	if err != nil {
		return nil, err
	}

	return &authorizationResponse{
		clientID:       b.clientID,
		redirectionURI: redirectionURI,
		responseType:   b.responseType,
		scope:          b.scope,
		state:          b.state,
		code:           b.code,
		token:          b.token,
		tokenType:      b.tokenType,
		expiresIn:      b.expiresIn,
	}, nil
}

func (b *AuthResponseBuilder) buildResponseParams() (url.Values, error) {
	params := url.Values{}

	switch b.responseType {
	case ResponseTypeCode:
		if b.code == "" {
			return nil, errors.New("missing authorization code")
		}

		if b.token != "" || b.tokenType != "" || b.expiresIn != 0 {
			return nil, errors.New("unexpected access token parameters")
		}

		params.Set("code", b.code)

	case ResponseTypeToken:
		if b.token == "" {
			return nil, errors.New("missing access token")
		}

		if b.tokenType == "" {
			return nil, errors.New("missing token type")
		}

		if b.code != "" {
			return nil, errors.New("unexpected authorization code")
		}

		if b.expiresIn < 0 {
			return nil, errors.New("invalid expires_in")
		}

		params.Set("access_token", b.token)
		params.Set("token_type", b.tokenType)

		if b.expiresIn > 0 {
			params.Set("expires_in", strconv.Itoa(b.expiresIn))
		}

		if b.scope != "" {
			params.Set("scope", b.scope)
		}

	default:
		return nil, errors.New("invalid response type")
	}

	if b.state != "" {
		params.Set("state", b.state)
	}

	return params, nil
}

func (b *AuthResponseBuilder) buildRedirectionURI(
	params url.Values,
) (url.URL, error) {
	uri := b.redirectionURI

	switch b.responseType {
	case ResponseTypeCode:
		query, err := url.ParseQuery(uri.RawQuery)
		if err != nil {
			return url.URL{}, err
		}

		for key, values := range params {
			if query.Has(key) {
				return url.URL{}, errors.New("duplicate response parameter: " + key)
			}

			query[key] = values
		}

		uri.RawQuery = query.Encode()

	case ResponseTypeToken:
		encoded := params.Encode()

		fragment, err := url.PathUnescape(encoded)
		if err != nil {
			return url.URL{}, err
		}

		uri.Fragment = fragment
		uri.RawFragment = encoded

	default:
		return url.URL{}, errors.New("invalid response type")
	}

	return uri, nil
}
