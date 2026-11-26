package oauth2

import (
	"encoding/json"
	"errors"
	"fmt"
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

func DecodeAuthServerMetadata(body io.Reader) (AuthServerMetadata, error) {
	var data json.RawMessage

	if err := json.NewDecoder(body).Decode(&data); err != nil {
		return nil, err
	}

	var fields map[string]json.RawMessage

	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, err
	}

	if fields == nil {
		return nil, errors.New("expected JSON object")
	}

	var raw authServerMetadataDTO

	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}

	present := make(map[string]bool, len(fields))

	for key := range fields {
		present[key] = true
	}

	return newAuthServerMetadata(raw, present)
}

func newAuthServerMetadata(
	raw authServerMetadataDTO,
	present map[string]bool,
) (res *authServerMetadata, err error) {
	res = &authServerMetadata{
		data:    raw,
		present: present,
	}

	var uri *url.URL

	if present["issuer"] {
		if uri, err = url.Parse(raw.Issuer); err != nil {
			return nil, fmt.Errorf("invalid issuer: %w", err)
		}
		res.issuer = *uri
	}

	if present["authorization_endpoint"] {
		if uri, err = url.Parse(raw.AuthorizationEndpoint); err != nil {
			return nil, fmt.Errorf("invalid authorization_endpoint: %w", err)
		}
		res.authorizationEndpoint = *uri
	}

	if present["token_endpoint"] {
		if uri, err = url.Parse(raw.TokenEndpoint); err != nil {
			return nil, fmt.Errorf("invalid token_endpoint: %w", err)
		}
		res.tokenEndpoint = *uri
	}

	if present["jwks_uri"] {
		if uri, err = url.Parse(raw.JwksURI); err != nil {
			return nil, fmt.Errorf("invalid jwks_uri: %w", err)
		}
		res.jwksURI = *uri
	}

	if present["registration_endpoint"] {
		if uri, err = url.Parse(raw.RegistrationEndpoint); err != nil {
			return nil, fmt.Errorf("invalid registration_endpoint: %w", err)
		}
		res.registrationEndpoint = *uri
	}

	if present["service_documentation"] {
		if uri, err = url.Parse(raw.ServiceDocumentation); err != nil {
			return nil, fmt.Errorf("invalid service_documentation: %w", err)
		}
		res.serviceDocumentation = *uri
	}

	if present["op_policy_uri"] {
		if uri, err = url.Parse(raw.OpPolicyURI); err != nil {
			return nil, fmt.Errorf("invalid op_policy_uri: %w", err)
		}
		res.opPolicyURI = *uri
	}

	if present["op_tos_uri"] {
		if uri, err = url.Parse(raw.OpTosURI); err != nil {
			return nil, fmt.Errorf("invalid op_tos_uri: %w", err)
		}
		res.opTosURI = *uri
	}

	if present["revocation_endpoint"] {
		if uri, err = url.Parse(raw.RevocationEndpoint); err != nil {
			return nil, fmt.Errorf("invalid revocation_endpoint: %w", err)
		}
		res.revocationEndpoint = *uri
	}

	if present["introspection_endpoint"] {
		if uri, err = url.Parse(raw.IntrospectionEndpoint); err != nil {
			return nil, fmt.Errorf("invalid introspection_endpoint: %w", err)
		}
		res.introspectionEndpoint = *uri
	}

	return res, nil
}
