package authserver

import (
	"net/http"

	"goauth/auth"
	"goauth/authgrant"
)

func AuthorizationEndpointHandler(endpoint *auth.AuthorizationEndpoint) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			return
		}
		request, protocolErr := authgrant.DecodeAuthorizationRequest(r)
		if protocolErr != nil {
			return
		}
		handler, ok := endpoint.ResponseTypes[request.ResponseType()]
		if !ok {
			return
		}
		_, err := handler.HandleAuthorizationType(request)
		if err != nil {
			return
		}
	}
}
