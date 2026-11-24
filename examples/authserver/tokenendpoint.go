package authserver

import (
	"net/http"

	"goauth/auth"
	"goauth/oauth2"
)

func TokenEndpointHandler(endpoint *auth.TokenEndpoint) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var err error
		var request oauth2.AccessTokenRequest
		var response oauth2.AccessTokenResponse
		if err = r.ParseForm(); err != nil {
			http.Error(w, "invalid_request", http.StatusBadRequest)
			return
		}
		params := r.Form
		if request, err = auth.BuildAccessTokenRequest(params); err != nil {
			return
		}
		handler, ok := endpoint.GrantTypes[request.GrantType]
		if !ok {
			return
		}

		if response, err = handler.HandleGrantType(request); err != nil {
			return
		}
		response.State()
		// TODO handle return
	}
}

type AuthorizationCodeGranTypeTokenHandler struct{}

func (h *AuthorizationCodeGranTypeTokenHandler) HandleGrantType(r oauth2.AccessTokenRequest) (res oauth2.AccessTokenResponse, err error) {
	// TODO: verify auth type, query code, create token etc
	return
}
