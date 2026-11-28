package authgrant

import (
	"mime"
	"net/http"
	"net/url"
	"strings"

	"goauth/oauth2"
)

func DecodeAuthorizationRequest(r *http.Request) (Request, *oauth2.ProtocolError) {
	// TODO: MUST support Get, and May support POST, validations -> in auth serverver config
	if r.Method == http.MethodPost {
		if err := requireFormContentType(r); err != nil {
			return nil, err
		}
	}
	if err := r.ParseForm(); err != nil {
		return nil, &oauth2.ProtocolError{Code: oauth2.ErrorInvalidRequest, Description: "malformed authorization parameters"}
	}
	values := r.Form
	if err := oauth2.ValidateParameters(values, "response_type", "client_id"); err != nil {
		return nil, err
	}
	responseType := values.Get("response_type")
	switch oauth2.ResponseType(responseType) {
	case oauth2.ResponseTypeCode, oauth2.ResponseTypeToken:
	default:
		return nil, &oauth2.ProtocolError{Code: oauth2.ErrorUnsupportedResponseType, Description: "unsupported response_type"}
	}
	redirectURI, err := decodeRedirectURI(values)
	if err != nil {
		return nil, err
	}
	scope, err := oauth2.DecodeScope(values.Get("scope"))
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

func DecodeTokenRequest(r *http.Request) (url.Values, *oauth2.ProtocolError) {
	if r.Method != http.MethodPost {
		return nil, &oauth2.ProtocolError{Code: oauth2.ErrorInvalidRequest, Description: "token requests require POST"}
	}
	if err := requireFormContentType(r); err != nil {
		return nil, err
	}
	if err := r.ParseForm(); err != nil {
		return nil, &oauth2.ProtocolError{Code: oauth2.ErrorInvalidRequest, Description: "malformed token parameters"}
	}
	return r.PostForm, nil
}

func validateTokenGrant(values url.Values, grantType string, required ...string) *oauth2.ProtocolError {
	if err := oauth2.ValidateParameters(values, required...); err != nil {
		return err
	}
	if values.Get("grant_type") != grantType {
		return &oauth2.ProtocolError{Code: oauth2.ErrorInvalidRequest, Description: "expected grant_type " + grantType}
	}
	return nil
}

func DecodeCodeTokenRequest(values url.Values) (CodeTokenRequest, *oauth2.ProtocolError) {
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

func DecodeResourceOwnerTokenRequest(values url.Values) (ResourceOwnerTokenRequest, *oauth2.ProtocolError) {
	if err := validateTokenGrant(values, oauth2.GrantTypePassword, "grant_type", "username", "password"); err != nil {
		return nil, err
	}
	scope, err := oauth2.DecodeScope(values.Get("scope"))
	if err != nil {
		return nil, err
	}
	return &resourceOwnerTokenRequest{
		username: values.Get("username"),
		password: values.Get("password"),
		scope:    scope,
	}, nil
}

func DecodeClientCredentialsTokenRequest(values url.Values) (ClientCredentialsTokenRequest, *oauth2.ProtocolError) {
	if err := validateTokenGrant(values, oauth2.GrantTypeClientCredentials, "grant_type"); err != nil {
		return nil, err
	}
	scope, err := oauth2.DecodeScope(values.Get("scope"))
	if err != nil {
		return nil, err
	}
	return &clientCredentialsTokenRequest{scope: scope}, nil
}

func DecodeRefreshTokenTokenRequest(values url.Values) (RefreshTokenTokenRequest, *oauth2.ProtocolError) {
	if err := validateTokenGrant(values, oauth2.GrantTypeRefreshToken, "grant_type", "refresh_token"); err != nil {
		return nil, err
	}
	scope, err := oauth2.DecodeScope(values.Get("scope"))
	if err != nil {
		return nil, err
	}
	return &refreshTokenTokenRequest{
		refreshToken: values.Get("refresh_token"),
		scope:        scope,
	}, nil
}

func requireFormContentType(r *http.Request) *oauth2.ProtocolError {
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" {
		return &oauth2.ProtocolError{Code: oauth2.ErrorInvalidRequest, Description: "expected application/x-www-form-urlencoded body"}
	}
	if charset := params["charset"]; charset != "" && !strings.EqualFold(charset, "UTF-8") {
		return &oauth2.ProtocolError{Code: oauth2.ErrorInvalidRequest, Description: "form encoding must be UTF-8"}
	}
	return nil
}

// TODO move to core?
func decodeRedirectURI(values url.Values) (url.URL, *oauth2.ProtocolError) {
	raw := values.Get("redirect_uri")
	if raw == "" {
		return url.URL{}, nil
	}
	uri, err := oauth2.ParseRedirectURI(raw)
	if err != nil || strings.Contains(raw, "#") {
		return url.URL{}, &oauth2.ProtocolError{Code: oauth2.ErrorInvalidRequest, Description: "invalid redirect_uri"}
	}
	return uri, nil
}
