package authserver

import (
	"net/http"
	"net/url"

	"goauth/auth"
	"goauth/authgrant"
	"goauth/oauth2"
)

func TokenEndpointHandler(endpoint *auth.TokenEndpoint) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var err error
		var request url.Values
		var response authgrant.AccessTokenResponse
		if request, err = authgrant.DecodeTokenRequest(r); err != nil {
			return
		}
		handler, ok := endpoint.GrantTypes[oauth2.GrantType(request.Get("grant_type"))]
		if !ok {
			return
		}

		if response, err = handler.HandleGrantType(request); err != nil {
			return
		}
		response.AcessToken()

		// TODO handle return
	}
}

type AuthorizationCodeGranTypeTokenHandler struct{}

func (h *AuthorizationCodeGranTypeTokenHandler) HandleGrantType(r url.Values) (res authgrant.AccessTokenResponse, err error) {
	// TODO: verify auth type, query code, create tor authgrant.TokenRequest
	var tokenReq authgrant.CodeTokenRequest
	if tokenReq, err = authgrant.DecodeCodeTokenRequest(r); err != nil {
		return
	}

	tokenReq.ClientID()
	return
}

var _ auth.GrantTypeHandler = (*AuthorizationCodeGranTypeTokenHandler)(nil)

type ResourceOwnerPasswordGranTypeTokenHandler struct{}

func (h *ResourceOwnerPasswordGranTypeTokenHandler) HandleGrantType(r url.Values) (res authgrant.AccessTokenResponse, err error) {
	var tokenReq authgrant.ResourceOwnerTokenRequest
	if tokenReq, err = authgrant.DecodeResourceOwnerTokenRequest(r); err != nil {
		return
	}

	tokenReq.Password()

	return
}

var _ auth.GrantTypeHandler = (*ResourceOwnerPasswordGranTypeTokenHandler)(nil)
