package authgrant

import (
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	"goauth/oauth2"
)

func DecodeAuthorizationRequest(r *http.Request) (Request, error) {
	// TODO: MUST support Get, and May support POST, validations -> in auth serverver config
	if r.Method == http.MethodPost {
		if err := requireFormContentType(r); err != nil {
			return nil, err
		}
	}
	if err := r.ParseForm(); err != nil {
		return nil, decodeError(ErrorInvalidRequest, "malformed authorization parameters")
	}
	values := r.Form
	if err := validateParameters(values, "response_type", "client_id"); err != nil {
		return nil, err
	}
	responseType := values.Get("response_type")
	switch oauth2.ResponseType(responseType) {
	case oauth2.ResponseTypeCode, oauth2.ResponseTypeToken:
	default:
		return nil, decodeError(ErrorUnsupportedResponseType, "unsupported response_type")
	}
	redirectURI, err := decodeRedirectURI(values)
	if err != nil {
		return nil, err
	}
	scope, err := decodeScope(values.Get("scope"))
	if err != nil {
		return nil, err
	}
	return &authorizationRequest{
		responseType: responseType,
		clientID:     values.Get("client_id"),
		redirectURI:  redirectURI,
		scope:        scope,
		state:        values.Get("state"),
	}, nil
}

func DecodeTokenRequest(r *http.Request) (url.Values, error) {
	if r.Method != http.MethodPost {
		return nil, decodeError(ErrorInvalidRequest, "token requests require POST")
	}
	if err := requireFormContentType(r); err != nil {
		return nil, err
	}
	if err := r.ParseForm(); err != nil {
		return nil, decodeError(ErrorInvalidRequest, "malformed token parameters")
	}
	return r.PostForm, nil
}

func validateTokenGrant(values url.Values, grantType string, required ...string) error {
	if err := validateParameters(values, required...); err != nil {
		return err
	}
	if values.Get("grant_type") != grantType {
		return decodeError(ErrorInvalidRequest, "expected grant_type "+grantType)
	}
	return nil
}

func DecodeCodeTokenRequest(values url.Values) (CodeTokenRequest, error) {
	if err := validateTokenGrant(values, oauth2.GrantTypeAuthorizationCode, "grant_type", "code"); err != nil {
		return nil, err
	}
	redirectURI, err := decodeRedirectURI(values)
	if err != nil {
		return nil, err
	}
	return &codeTokenRequest{
		code:        values.Get("code"),
		redirectURI: redirectURI,
		clientID:    values.Get("client_id"),
	}, nil
}

func DecodeResourceOwnerTokenRequest(values url.Values) (ResourceOwnerTokenRequest, error) {
	if err := validateTokenGrant(values, oauth2.GrantTypePassword, "grant_type", "username", "password"); err != nil {
		return nil, err
	}
	scope, err := decodeScope(values.Get("scope"))
	if err != nil {
		return nil, err
	}
	return &resourceOwnerTokenRequest{
		username: values.Get("username"),
		password: values.Get("password"),
		scope:    scope,
	}, nil
}

func DecodeClientCredentialsTokenRequest(values url.Values) (ClientCredentialsTokenRequest, error) {
	if err := validateTokenGrant(values, oauth2.GrantTypeClientCredentials, "grant_type"); err != nil {
		return nil, err
	}
	scope, err := decodeScope(values.Get("scope"))
	if err != nil {
		return nil, err
	}
	return &clientCredentialsTokenRequest{scope: scope}, nil
}

func DecodeRefreshTokenTokenRequest(values url.Values) (RefreshTokenTokenRequest, error) {
	if err := validateTokenGrant(values, oauth2.GrantTypeRefreshToken, "grant_type", "refresh_token"); err != nil {
		return nil, err
	}
	scope, err := decodeScope(values.Get("scope"))
	if err != nil {
		return nil, err
	}
	return &refreshTokenTokenRequest{
		refreshToken: values.Get("refresh_token"),
		scope:        scope,
	}, nil
}

func requireFormContentType(r *http.Request) error {
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" {
		return decodeError(ErrorInvalidRequest, "expected application/x-www-form-urlencoded body")
	}
	if charset := params["charset"]; charset != "" && !strings.EqualFold(charset, "UTF-8") {
		return decodeError(ErrorInvalidRequest, "form encoding must be UTF-8")
	}
	return nil
}

func validateParameters(values url.Values, required ...string) error {
	for name, entries := range values {
		if len(entries) > 1 {
			return decodeError(ErrorInvalidRequest, "request parameters must not be repeated")
		}
		if !utf8.ValidString(name) || (len(entries) == 1 && !utf8.ValidString(entries[0])) {
			return decodeError(ErrorInvalidRequest, "request parameters must be UTF-8")
		}
	}
	for _, name := range required {
		if values.Get(name) == "" {
			return decodeError(ErrorInvalidRequest, "missing "+name)
		}
	}
	return nil
}

// TODO move to core?
func decodeRedirectURI(values url.Values) (url.URL, error) {
	raw := values.Get("redirect_uri")
	if raw == "" {
		return url.URL{}, nil
	}
	uri, err := oauth2.ParseRedirectURI(raw)
	if err != nil || strings.Contains(raw, "#") {
		return url.URL{}, decodeError(ErrorInvalidRequest, "invalid redirect_uri")
	}
	return uri, nil
}

// TODO move to core?
// https://datatracker.ietf.org/doc/html/rfc6749#section-3.1
var scopeTokenPattern = regexp.MustCompile(`^[\x21\x23-\x5B\x5D-\x7E]+$`)

func decodeScope(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}

	scope := strings.Split(raw, " ")
	for _, token := range scope {
		if token == "" {
			return nil, decodeError(ErrorInvalidScope, "malformed scope")
		}

		if !scopeTokenPattern.MatchString(token) {
			return nil, decodeError(ErrorInvalidScope, "malformed scope")
		}
	}

	return scope, nil
}

func decodeError(code, description string) *ProtocolError {
	return &ProtocolError{
		Code:        code,
		Description: description,
	}
}
