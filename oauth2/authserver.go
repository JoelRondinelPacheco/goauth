package oauth2

import "net/url"

// https://datatracker.ietf.org/doc/html/rfc8414
type AuthServerMetadata struct {
	Issuer                                             string
	AuthorizationEndpoint                              url.URL
	TokenEndpoint                                      url.URL
	JwksURI                                            url.URL
	RegistrationEndpoint                               url.URL
	ScopesSupported                                    []string
	ResponseTypesSupported                             []ResponseType // OR string for extensibility?
	GrantTypeSupported                                 []GrantType
	TokenEndpointAuthMethodsSupported                  []TokenEndpointAuthMethod
	TokenEndpointAuthSigningAlgValuesSupported         []string
	ServiceDocumentation                               url.URL
	UiLocalesSupported                                 []string
	OpPolicyURI                                        url.URL
	OpTosURI                                           url.URL
	RevocationEndpoint                                 url.URL
	RevocationEndpointAuthMethodsSupported             []TokenEndpointAuthMethod
	RevocationEndpointAuthSigningAlgValuesSupported    []string
	InstrospectionEndpoint                             url.URL
	IntrospectionEndpointAuthMethodsSupported          []TokenEndpointAuthMethod
	IntrospectionEndpointAuthSigningAlgValuesSupported []string
	CodeChallengeMethodsSupported                      []string // TODO: add types
}
