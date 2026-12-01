package client

import (
	"encoding/json"
	"io"
	"net/url"
	"slices"
	"time"

	"goauth/oauth2"
)

type Metadata struct {
	RedirectURIs            []url.URL
	TokenEndpointAuthMethod string
	GrantTypes              []string
	ResponseTypes           []string

	Name      string
	ClientURI url.URL
	LogoURI   url.URL
	Scope     string
	Contacts  []string
	TosURI    url.URL
	PolicyURI url.URL

	JwksURI         url.URL
	Jwks            json.RawMessage
	SoftwareID      string
	SoftwareVersion string
}

type Registration struct {
	Metadata
	SoftwareStatement string // TODO create type
}

type Registered struct {
	ClientID              string
	ClientSecretHash      string
	ClientIDIssuedAt      time.Time
	ClientSecretExpiresAt time.Time

	Metadata Metadata
}

func (r *Registration) ApplyDefaults() {
	if r.TokenEndpointAuthMethod == "" {
		r.TokenEndpointAuthMethod = string(oauth2.TokenEndpointAuthMethodClientSecretBasic)
	}

	if r.GrantTypes == nil {
		r.GrantTypes = []string{"authorization_code"}
	}

	if r.ResponseTypes == nil {
		r.ResponseTypes = []string{"code"}
	}
}

// Auth servers should perform specific validations
func (r *Registration) Validate() *oauth2.ProtocolError {
	return r.Metadata.Validate()
}

func (m Metadata) Validate() *oauth2.ProtocolError {
	if err := ValidateGrantAndResponseTypes(m.GrantTypes, m.ResponseTypes); err != nil {
		return err
	}
	if err := ValidateRequiredRedirectURIs(m.GrantTypes, m.RedirectURIs); err != nil {
		return err
	}
	for _, uri := range m.RedirectURIs {
		if err := oauth2.ValidateRedirectURI(uri); err != nil {
			err.Code = string(oauth2.InvalidRedirectURI)
			return err
		}
	}
	for _, uri := range []url.URL{m.ClientURI, m.LogoURI, m.TosURI, m.PolicyURI, m.JwksURI} {
		if uri.String() == "" {
			continue
		}
		if _, err := oauth2.ParseHTTPURI(uri.String()); err != nil {
			return NewClientRegistrationError(oauth2.InvalidClientMetadata, "invalid metadata URL")
		}
	}
	if _, err := oauth2.DecodeScope(m.Scope); err != nil {
		return NewClientRegistrationError(oauth2.InvalidClientMetadata, "invalid scope")
	}
	return ValidateJwks(m.JwksURI, m.Jwks)
}

func ParseMetadata(raw ClientMetadata) (res Metadata, err *oauth2.ProtocolError) {
	res.TokenEndpointAuthMethod = raw.TokenEndpointAuthMethod
	res.GrantTypes = raw.GrantTypes
	res.ResponseTypes = raw.ResponseTypes
	res.Name = raw.Name
	res.Scope = raw.Scope
	res.Contacts = raw.Contacts
	res.Jwks = raw.Jwks
	res.SoftwareID = raw.SoftwareID
	res.SoftwareVersion = raw.SoftwareVersion

	if raw.RedirectURIs != nil {
		res.RedirectURIs = make([]url.URL, 0, len(raw.RedirectURIs))
	}
	for _, value := range raw.RedirectURIs {
		uri, err := oauth2.ParseRedirectURI(value)
		if err != nil {
			err.Code = string(oauth2.InvalidRedirectURI)
			return Metadata{}, err
		}
		res.RedirectURIs = append(res.RedirectURIs, uri)
	}
	for _, field := range []struct {
		name   string
		value  string
		target *url.URL
	}{
		{"client_uri", raw.ClientURI, &res.ClientURI},
		{"logo_uri", raw.LogoURI, &res.LogoURI},
		{"tos_uri", raw.TosURI, &res.TosURI},
		{"policy_uri", raw.PolicyURI, &res.PolicyURI},
		{"jwks_uri", raw.JwksURI, &res.JwksURI},
	} {
		if field.value == "" {
			continue
		}
		uri, err := oauth2.ParseHTTPURI(field.value)
		if err != nil {
			return Metadata{}, NewClientRegistrationError(oauth2.InvalidClientMetadata, "invalid "+field.name)
		}
		*field.target = uri
	}
	return res, nil
}

func NewRegistration(body io.Reader) (Registration, *oauth2.ProtocolError) {
	var data json.RawMessage
	decoder := json.NewDecoder(body)
	if err := decoder.Decode(&data); err != nil {
		return Registration{}, NewClientRegistrationError(oauth2.InvalidClientMetadata, "invalid registration JSON")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil || fields == nil {
		return Registration{}, NewClientRegistrationError(oauth2.InvalidClientMetadata, "expected JSON object")
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return Registration{}, NewClientRegistrationError(oauth2.InvalidClientMetadata, "expected a single JSON object")
	}
	var req ClientRegistrationRequest
	if err := json.Unmarshal(data, &req); err != nil {
		return Registration{}, NewClientRegistrationError(oauth2.InvalidClientMetadata, "invalid registration metadata")
	}
	metadata, err := ParseMetadata(req.ClientMetadata)
	if err != nil {
		return Registration{}, err
	}
	return Registration{Metadata: metadata, SoftwareStatement: req.SoftwareStatement}, nil
}

func (m Metadata) ToDTO() ClientMetadata {
	var redirectURIs []string

	if m.RedirectURIs != nil {
		redirectURIs = make([]string, len(m.RedirectURIs))

		for i, uri := range m.RedirectURIs {
			redirectURIs[i] = uri.String()
		}
	}

	return ClientMetadata{
		RedirectURIs:            redirectURIs,
		TokenEndpointAuthMethod: m.TokenEndpointAuthMethod,
		GrantTypes:              m.GrantTypes,
		ResponseTypes:           m.ResponseTypes,

		Name:      m.Name,
		ClientURI: m.ClientURI.String(),
		LogoURI:   m.LogoURI.String(),
		Scope:     m.Scope,
		Contacts:  m.Contacts,
		TosURI:    m.TosURI.String(),
		PolicyURI: m.PolicyURI.String(),

		JwksURI:         m.JwksURI.String(),
		Jwks:            m.Jwks,
		SoftwareID:      m.SoftwareID,
		SoftwareVersion: m.SoftwareVersion,
	}
}

func (c Registered) ToRegistrationResponseDTO(
	clientSecret string,
) ClientRegistrationResponse {
	res := ClientRegistrationResponse{
		ClientMetadata: c.Metadata.ToDTO(),
		ClientID:       c.ClientID,
		ClientSecret:   clientSecret,
	}

	if !c.ClientIDIssuedAt.IsZero() {
		res.ClientIDIssuedAt = c.ClientIDIssuedAt.Unix()
	}

	if clientSecret != "" {
		expiresAt := int64(0)

		if !c.ClientSecretExpiresAt.IsZero() {
			expiresAt = c.ClientSecretExpiresAt.Unix()
		}

		res.ClientSecretExpiresAt = &expiresAt
	}

	return res
}

func ValidateRequiredRedirectURIs(
	grantTypes []string,
	redirectURIs []url.URL,
) *oauth2.ProtocolError {
	requiresRedirection :=
		slices.Contains(grantTypes, string(oauth2.GrantTypeAuthorizationCode)) ||
			slices.Contains(grantTypes, string(oauth2.GrantTypeImplicit))

	if requiresRedirection && len(redirectURIs) == 0 {
		return NewClientRegistrationError(oauth2.InvalidClientMetadata,
			"redirect_uris is required for redirect-based grant types",
		)
	}

	return nil
}
