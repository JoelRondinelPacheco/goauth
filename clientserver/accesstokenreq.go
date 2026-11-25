package clientserver

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"goauth/oauth2"
)

// TODO: check if state is needed
func AcessTokenRequestHTTP(req oauth2.AccessTokenRequest, ctx context.Context, tokenEndpoint url.URL) (*http.Request, error) {
	values := url.Values{"grant_type": {string(req.GrantType)}}

	switch req.GrantType {
	case oauth2.GrantTypeAuthorizationCode:
		values.Set("code", req.Code)
		if req.RedirectionURI.String() != "" {
			values.Set("redirect_uri", req.RedirectionURI.String())
		}
	case oauth2.GrantTypePassword:
		values.Set("username", req.Username)
		values.Set("password", req.Password)
	case oauth2.GrantTypeRefreshToken:
		values.Set("refresh_token", req.RefreshToken)
	}

	if req.ClientID != "" {
		values.Set("client_id", req.ClientID)
	}
	if req.Scope != "" {
		values.Set("scope", req.Scope)
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint.String(), strings.NewReader(values.Encode()))
	if err != nil {
		return nil, err
	}

	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r, nil
}
