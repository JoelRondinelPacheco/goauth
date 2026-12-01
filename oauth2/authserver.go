package oauth2

import (
	"encoding/json"
	"io"
	"net/url"
	"slices"
)

// https://datatracker.ietf.org/doc/html/rfc8414
type authServerMetadataDTO struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint,omitempty"`
	TokenEndpoint         string `json:"token_endpoint,omitempty"`
	JwksURI               string `json:"jwks_uri,omitempty"`
	RegistrationEndpoint  string `json:"registration_endpoint,omitempty"`

	ScopesSupported        []string `json:"scopes_supported,omitzero"`
	ResponseTypesSupported []string `json:"response_types_supported"`
	ResponseModesSupported []string `json:"response_modes_supported,omitzero"`
	GrantTypesSupported    []string `json:"grant_types_supported,omitzero"`

	TokenEndpointAuthMethodsSupported          []string `json:"token_endpoint_auth_methods_supported,omitzero"`
	TokenEndpointAuthSigningAlgValuesSupported []string `json:"token_endpoint_auth_signing_alg_values_supported,omitzero"`

	ServiceDocumentation string   `json:"service_documentation,omitempty"`
	UiLocalesSupported   []string `json:"ui_locales_supported,omitzero"`
	OpPolicyURI          string   `json:"op_policy_uri,omitempty"`
	OpTosURI             string   `json:"op_tos_uri,omitempty"`

	RevocationEndpoint                              string   `json:"revocation_endpoint,omitempty"`
	RevocationEndpointAuthMethodsSupported          []string `json:"revocation_endpoint_auth_methods_supported,omitzero"`
	RevocationEndpointAuthSigningAlgValuesSupported []string `json:"revocation_endpoint_auth_signing_alg_values_supported,omitzero"`

	IntrospectionEndpoint                              string   `json:"introspection_endpoint,omitempty"`
	IntrospectionEndpointAuthMethodsSupported          []string `json:"introspection_endpoint_auth_methods_supported,omitzero"`
	IntrospectionEndpointAuthSigningAlgValuesSupported []string `json:"introspection_endpoint_auth_signing_alg_values_supported,omitzero"`

	CodeChallengeMethodsSupported []string `json:"code_challenge_methods_supported,omitzero"`

	SignedMetadata string `json:"signed_metadata,omitempty"`
}
type authServerMetadata struct {
	data    authServerMetadataDTO
	present map[string]bool

	issuer                url.URL
	authorizationEndpoint url.URL
	tokenEndpoint         url.URL
	jwksURI               url.URL
	registrationEndpoint  url.URL
	serviceDocumentation  url.URL
	opPolicyURI           url.URL
	opTosURI              url.URL
	revocationEndpoint    url.URL
	introspectionEndpoint url.URL
}

func (m *authServerMetadata) Issuer() (url.URL, bool) {
	return m.issuer, m.present["issuer"]
}

func (m *authServerMetadata) AuthorizationEndpoint() (url.URL, bool) {
	return m.authorizationEndpoint, m.present["authorization_endpoint"]
}

func (m *authServerMetadata) TokenEndpoint() (url.URL, bool) {
	return m.tokenEndpoint, m.present["token_endpoint"]
}

func (m *authServerMetadata) JwksURI() (url.URL, bool) {
	return m.jwksURI, m.present["jwks_uri"]
}

func (m *authServerMetadata) RegistrationEndpoint() (url.URL, bool) {
	return m.registrationEndpoint, m.present["registration_endpoint"]
}

func (m *authServerMetadata) ScopesSupported() ([]string, bool) {
	return slices.Clone(m.data.ScopesSupported), m.present["scopes_supported"]
}

func (m *authServerMetadata) ResponseTypesSupported() ([]string, bool) {
	return slices.Clone(m.data.ResponseTypesSupported), m.present["response_types_supported"]
}

func (m *authServerMetadata) ResponseModesSupported() ([]string, bool) {
	return slices.Clone(m.data.ResponseModesSupported), m.present["response_modes_supported"]
}

func (m *authServerMetadata) GrantTypesSupported() ([]string, bool) {
	return slices.Clone(m.data.GrantTypesSupported), m.present["grant_types_supported"]
}

func (m *authServerMetadata) TokenEndpointAuthMethodsSupported() ([]string, bool) {
	return slices.Clone(m.data.TokenEndpointAuthMethodsSupported),
		m.present["token_endpoint_auth_methods_supported"]
}

func (m *authServerMetadata) TokenEndpointAuthSigningAlgValuesSupported() ([]string, bool) {
	return slices.Clone(m.data.TokenEndpointAuthSigningAlgValuesSupported),
		m.present["token_endpoint_auth_signing_alg_values_supported"]
}

func (m *authServerMetadata) ServiceDocumentation() (url.URL, bool) {
	return m.serviceDocumentation, m.present["service_documentation"]
}

func (m *authServerMetadata) UiLocalesSupported() ([]string, bool) {
	return slices.Clone(m.data.UiLocalesSupported), m.present["ui_locales_supported"]
}

func (m *authServerMetadata) OpPolicyURI() (url.URL, bool) {
	return m.opPolicyURI, m.present["op_policy_uri"]
}

func (m *authServerMetadata) OpTosURI() (url.URL, bool) {
	return m.opTosURI, m.present["op_tos_uri"]
}

func (m *authServerMetadata) RevocationEndpoint() (url.URL, bool) {
	return m.revocationEndpoint, m.present["revocation_endpoint"]
}

func (m *authServerMetadata) RevocationEndpointAuthMethodsSupported() ([]string, bool) {
	return slices.Clone(m.data.RevocationEndpointAuthMethodsSupported),
		m.present["revocation_endpoint_auth_methods_supported"]
}

func (m *authServerMetadata) RevocationEndpointAuthSigningAlgValuesSupported() ([]string, bool) {
	return slices.Clone(m.data.RevocationEndpointAuthSigningAlgValuesSupported),
		m.present["revocation_endpoint_auth_signing_alg_values_supported"]
}

func (m *authServerMetadata) IntrospectionEndpoint() (url.URL, bool) {
	return m.introspectionEndpoint, m.present["introspection_endpoint"]
}

func (m *authServerMetadata) IntrospectionEndpointAuthMethodsSupported() ([]string, bool) {
	return slices.Clone(m.data.IntrospectionEndpointAuthMethodsSupported),
		m.present["introspection_endpoint_auth_methods_supported"]
}

func (m *authServerMetadata) IntrospectionEndpointAuthSigningAlgValuesSupported() ([]string, bool) {
	return slices.Clone(m.data.IntrospectionEndpointAuthSigningAlgValuesSupported),
		m.present["introspection_endpoint_auth_signing_alg_values_supported"]
}

func (m *authServerMetadata) CodeChallengeMethodsSupported() ([]string, bool) {
	return slices.Clone(m.data.CodeChallengeMethodsSupported),
		m.present["code_challenge_methods_supported"]
}

func (m *authServerMetadata) SignedMetadata() (string, bool) {
	return m.data.SignedMetadata, m.present["signed_metadata"]
}

var _ AuthServerMetadata = (*authServerMetadata)(nil)

type AuthServerMetadata interface {
	Issuer() (url.URL, bool)
	AuthorizationEndpoint() (url.URL, bool)
	TokenEndpoint() (url.URL, bool)
	JwksURI() (url.URL, bool)
	RegistrationEndpoint() (url.URL, bool)

	ScopesSupported() ([]string, bool)
	ResponseTypesSupported() ([]string, bool)
	ResponseModesSupported() ([]string, bool)
	GrantTypesSupported() ([]string, bool)

	TokenEndpointAuthMethodsSupported() ([]string, bool)
	TokenEndpointAuthSigningAlgValuesSupported() ([]string, bool)

	ServiceDocumentation() (url.URL, bool)
	UiLocalesSupported() ([]string, bool)
	OpPolicyURI() (url.URL, bool)
	OpTosURI() (url.URL, bool)

	RevocationEndpoint() (url.URL, bool)
	RevocationEndpointAuthMethodsSupported() ([]string, bool)
	RevocationEndpointAuthSigningAlgValuesSupported() ([]string, bool)

	IntrospectionEndpoint() (url.URL, bool)
	IntrospectionEndpointAuthMethodsSupported() ([]string, bool)
	IntrospectionEndpointAuthSigningAlgValuesSupported() ([]string, bool)

	CodeChallengeMethodsSupported() ([]string, bool)

	SignedMetadata() (string, bool)
}

func DecodeAuthServerMetadata(body io.Reader) (AuthServerMetadata, *ProtocolError) {
	var data json.RawMessage

	if err := json.NewDecoder(body).Decode(&data); err != nil {
		return nil, ErrorDescription(ErrorInvalidRequest, "invalid authorization server metadata JSON")
	}

	var fields map[string]json.RawMessage

	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, ErrorDescription(ErrorInvalidRequest, "invalid authorization server metadata JSON")
	}

	if fields == nil {
		return nil, ErrorDescription(ErrorInvalidRequest, "expected JSON object")
	}

	var raw authServerMetadataDTO

	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, ErrorDescription(ErrorInvalidRequest, "invalid authorization server metadata JSON")
	}

	present := make(map[string]bool, len(fields))

	for key := range fields {
		present[key] = true
	}

	metadata, err := newAuthServerMetadata(raw, present)
	if err != nil {
		return nil, err
	}
	return metadata, nil
}

func newAuthServerMetadata(
	raw authServerMetadataDTO,
	present map[string]bool,
) (res *authServerMetadata, err *ProtocolError) {
	res = &authServerMetadata{
		data:    raw,
		present: present,
	}

	if !present["issuer"] {
		return nil, ErrorDescription(ErrorInvalidRequest, "missing issuer")
	}
	if res.issuer, err = ParseIssuerURI(raw.Issuer); err != nil {
		return nil, err
	}
	for _, field := range []struct {
		name     string
		value    string
		target   *url.URL
		endpoint bool
	}{
		{"authorization_endpoint", raw.AuthorizationEndpoint, &res.authorizationEndpoint, true},
		{"token_endpoint", raw.TokenEndpoint, &res.tokenEndpoint, true},
		{"jwks_uri", raw.JwksURI, &res.jwksURI, true},
		{"registration_endpoint", raw.RegistrationEndpoint, &res.registrationEndpoint, true},
		{"service_documentation", raw.ServiceDocumentation, &res.serviceDocumentation, false},
		{"op_policy_uri", raw.OpPolicyURI, &res.opPolicyURI, false},
		{"op_tos_uri", raw.OpTosURI, &res.opTosURI, false},
		{"revocation_endpoint", raw.RevocationEndpoint, &res.revocationEndpoint, true},
		{"introspection_endpoint", raw.IntrospectionEndpoint, &res.introspectionEndpoint, true},
	} {
		if !present[field.name] {
			continue
		}
		var uri url.URL
		if field.endpoint {
			uri, err = ParseEndpointURI(field.value)
		} else {
			uri, err = ParseHTTPURI(field.value)
		}
		if err != nil {
			return nil, ErrorDescription(ErrorInvalidRequest, "invalid "+field.name)
		}
		*field.target = uri
	}
	return res, nil
}
