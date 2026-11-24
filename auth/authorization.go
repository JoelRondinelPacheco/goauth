package auth

import (
	"net/http"
	"net/url"
	"strings"

	"goauth/oauth2"
)

type AuthorizationEndpoint struct {
	URL url.URL // TODO validaciones
	// TODO: response type esta relacione a grant types, verificar
	ResponseTypes map[oauth2.ResponseType]AuthorizationTypeHandler
	ResponseModes []oauth2.ResponseMode
}

func DecodeAuthorizationRequest(req *http.Request) (res oauth2.AuthRequest, err error) {
	var values url.Values
	var redirectURI url.URL
	if values, err = url.ParseQuery(req.URL.RawQuery); err != nil {
		return oauth2.AuthRequest{}, err
	}
	builder := oauth2.NewAuthRequestBuilder().
		ClientID(values.Get("client_id")).
		ResponseType(values.Get("response_type")).
		Scopes(strings.Split(values.Get("scope"), " ")).
		State(values.Get("state"))

	if raw := values.Get("redirect_uri"); raw != "" {
		if redirectURI, err = oauth2.ParseRedirectURI(raw); err != nil {
			return oauth2.AuthRequest{}, err
		}
		builder = builder.RedirectURI(redirectURI)
	}
	res, err = builder.Build()
	return
}
