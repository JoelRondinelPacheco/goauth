package auth

import (
	"net/url"

	"goauth/oauth2"
)

type TokenEndpoint struct {
	URL         url.URL
	AuthMethods []oauth2.TokenEndpointAuthMethod
	// Firma soportada para el token que usa el cliente para authenticarse, no del access token issued
	AuthSigningAlgValues []string // Should support RS256
	GrantTypes           map[oauth2.GrantType]GrantTypeHandler
}
