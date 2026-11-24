package oauth2

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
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

func (b *AuthRequestBuilder) ClientID(clientID string) *AuthRequestBuilder {
	b.clientID = clientID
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

// TODO check
func (b *AuthRequestBuilder) BuildFromRequest(req *http.Request) (AuthRequest, error) {
	values, err := url.ParseQuery(req.URL.RawQuery)
	if err != nil {
		return AuthRequest{}, err
	}
	if err != nil {
		return AuthRequest{}, err
	}
	parsed := &AuthRequestBuilder{
		clientID:     values.Get("client_id"),
		responseType: values.Get("response_type"),
		state:        values.Get("state"),
	}
	scopes := strings.Split(values.Get("scope"), " ")
	parsed = parsed.Scopes(scopes)
	if raw := values.Get("redirect_uri"); raw != "" {
		parsed.redirectURI, err = ParseRedirectURI(raw)
		if err != nil {
			return AuthRequest{}, err
		}
	}
	return parsed.Build()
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

// TODO marshall to json?

type AuthResponseBuilder struct {
	clientID       string
	redirectionURI url.URL
	responseType   ResponseType
	scope          string
	state          string

	code  string
	token string
}

func NewAuthResponseBuilder() *AuthResponseBuilder {
	return &AuthResponseBuilder{}
}

func (b *AuthResponseBuilder) FromRequest(req AuthRequest) *AuthResponseBuilder {
	b.clientID = req.ClientID
	b.redirectionURI = req.RedirectURI
	b.responseType = req.ResponseType
	b.state = req.State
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

func (b *AuthResponseBuilder) BuildRedirectionURL() (url.URL, error) {
	if err := ValidateRedirectURI(b.redirectionURI); err != nil {
		return url.URL{}, err
	}
	switch b.responseType {
	case ResponseTypeToken:
		if b.code == "" {
			return url.URL{}, errors.New("missing auth code")
		}
		q, err := url.ParseQuery(b.redirectionURI.RawQuery)
		if err != nil {
			return url.URL{}, err
		}
		q.Set("code", b.code)
		if b.state != "" {
			q.Set("state", b.state)
		}
		b.redirectionURI.RawQuery = q.Encode()
		return b.redirectionURI, nil

	case ResponseTypeCode:
		return url.URL{}, errors.New("not implemented")
	default:
		return url.URL{}, errors.New("invalid response type")
	}
}
