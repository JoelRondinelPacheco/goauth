package authserver

import (
	"net/http"

	"goauth/auth"
	"goauth/authgrant"
	"goauth/oauth2"
)

func AuthorizationEndpointHandler(endpoint *auth.AuthorizationEndpoint) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Auth server MUST verify the identity of the resource owner
		var err error
		var protocolErr *oauth2.ProtocolError
		var responseType string
		var request authgrant.Request

		if request, protocolErr = authgrant.DecodeAuthorizationRequest(r); protocolErr != nil {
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
