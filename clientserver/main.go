// Package clientserver provides implementation of auth2 for client servers
package clientserver

import (
	"encoding/json"
	"net/url"
	"time"
)

type RegisteredClient interface {
	ClientID() (string, bool)
	ClientSecret() (string, bool)
	ClientIDIssuedAt() (time.Time, bool)
	ClientSecretExpiresAt() (time.Time, bool)

	RedirectURIs() ([]url.URL, bool)
	TokenEndpointAuthMethod() (string, bool)
	GrantTypes() ([]string, bool)
	ResponseTypes() ([]string, bool)

	Name() (string, bool)
	ClientURI() (url.URL, bool)
	LogoURI() (url.URL, bool)
	Scope() (string, bool)
	Contacts() ([]string, bool)
	TosURI() (url.URL, bool)
	PolicyURI() (url.URL, bool)

	JwksURI() (url.URL, bool)
	Jwks() (json.RawMessage, bool)
	SoftwareID() (string, bool)
	SoftwareVersion() (string, bool)
}
