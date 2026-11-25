package oauth2

import (
	"encoding/json"
	"net/url"
)

type client struct {
	redirectURIs            []url.URL
	tokenEndpointAuthMethod TokenEndpointAuthMethod // use string?
	grantTypes              map[GrantType]bool      // Values ->
	responseTypes           map[ResponseType]bool   // "code", "token"
	// Check relation between grant types and response types https://datatracker.ietf.org/doc/html/rfc7591#section-2.1
	name      string  // Client name
	clientURI url.URL // info del client
	logoURI   url.URL
	scope     string // space separated list
	contacts  []string
	tosURI    url.URL // terms of service
	policyURI url.URL

	jwksURI         url.URL
	jwks            json.RawMessage
	softwareID      string // UUID
	softwareVersion string
}
