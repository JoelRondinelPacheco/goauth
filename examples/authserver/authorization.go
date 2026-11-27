package authserver

import (
	"net/http"

	"goauth/auth"
	"goauth/authgrant"
)

func AuthorizationEndpointHandler(endpoint *auth.AuthorizationEndpoint) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Auth server MUST verify identity of the resource owner
		var err error
		var responseType string
		var request authgrant.Request

		if request, err = authgrant.DecodeAuthorizationRequest(r); err != nil {
			return
		}
		handler, ok := endpoint.ResponseTypes[responseType]
		if !ok {
			return
		}
		response, err := handler.HandleAuthorizationType(request)
		if err != nil {
			// Return error, redirect based on error
			return
		}
		response.Parameters.Get("test")
		// TODO redirect to redirection uri
		// TODO reutnr/redirect based on resposne type
	}
}

// Response type handlers supported by the server
type AuthorizationCodeGrantAuthRequest struct{}

func (h *AuthorizationCodeGrantAuthRequest) HandleAuthorizationType(request authgrant.Request) (res authgrant.AuthorizationResult, err error) {
	// TODO Handle auth code permision
	return
}

type ImplicitGrantAuthRequest struct{}

func (h *ImplicitGrantAuthRequest) HandleAuthorizationType(request authgrant.Request) (res authgrant.AuthorizationResult, err error) {
	// TODO Handle token code permision
	return
}
