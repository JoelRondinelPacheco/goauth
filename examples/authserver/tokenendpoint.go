package authserver

import (
	"net/http"

	"goauth/auth"
	"goauth/authgrant"
	"goauth/client"
	"goauth/oauth2"
)

func TokenEndpointHandler(server *auth.AuthorizationServer) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		request, protocolErr := authgrant.DecodeTokenRequest(r)
		if protocolErr != nil {
			return
		}
		if protocolErr := oauth2.ValidateParameters(request, "grant_type"); protocolErr != nil {
			return
		}
		identity, err := server.AuthenticateClient(r.Context(), client.AuthenticationRequest{
			Authorization: r.Header.Values("Authorization"),
			Parameters:    request,
		})
		if err != nil {
			return
		}
		handler, ok := server.TokenEndpoint.GrantTypes[oauth2.GrantType(request.Get("grant_type"))]
		if !ok {
			return
		}
		response, err := handler.HandleGrantType(request, identity)
		if err != nil {
			return
		}
		if response == nil {
			return
		}
	}
}
