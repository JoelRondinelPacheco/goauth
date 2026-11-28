package client

import (
	"encoding/json"
	"errors"
	"fmt"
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
func (r *Registration) Validate() error {
	if err := ValidateGrantAndResponseTypes(
		r.GrantTypes,
		r.ResponseTypes,
	); err != nil {
		return err
	}

	if err := ValidateRequiredRedirectURIs(
		r.GrantTypes,
		r.RedirectURIs,
	); err != nil {
		return err
	}

	if err := ValidateJwks(r.JwksURI, r.Jwks); err != nil {
		return err
	}

	return nil
}

func ParseMetadata(raw ClientMetadata) (res Metadata, err error) {
	res.TokenEndpointAuthMethod = raw.TokenEndpointAuthMethod
	res.GrantTypes = raw.GrantTypes
	res.ResponseTypes = raw.ResponseTypes
	res.Name = raw.Name
	res.Scope = raw.Scope
	res.Contacts = raw.Contacts
	res.Jwks = raw.Jwks
	res.SoftwareID = raw.SoftwareID
	res.SoftwareVersion = raw.SoftwareVersion

	var redirectURI *url.URL

	if raw.RedirectURIs != nil {
		res.RedirectURIs = make([]url.URL, 0, len(raw.RedirectURIs))
	}

	for _, rawURI := range raw.RedirectURIs {
		if redirectURI, err = url.Parse(rawURI); err != nil {
			return res, fmt.Errorf("invalid redirect URI: %w", err)
		}

		if err = oauth2.ValidateRedirectURI(*redirectURI); err != nil {
			return
		}

		res.RedirectURIs = append(res.RedirectURIs, *redirectURI)
	}

	var uri *url.URL

	if raw.ClientURI != "" {
		if uri, err = url.Parse(raw.ClientURI); err != nil {
			return res, fmt.Errorf("invalid client_uri: %w", err)
		}
		res.ClientURI = *uri
	}

	if raw.LogoURI != "" {
		if uri, err = url.Parse(raw.LogoURI); err != nil {
			return res, fmt.Errorf("invalid logo_uri: %w", err)
		}
		res.LogoURI = *uri
	}

	if raw.TosURI != "" {
		if uri, err = url.Parse(raw.TosURI); err != nil {
			return res, fmt.Errorf("invalid tos_uri: %w", err)
		}
		res.TosURI = *uri
	}

	if raw.PolicyURI != "" {
		if uri, err = url.Parse(raw.PolicyURI); err != nil {
			return res, fmt.Errorf("invalid policy_uri: %w", err)
		}
		res.PolicyURI = *uri
	}

	if raw.JwksURI != "" {
		if uri, err = url.Parse(raw.JwksURI); err != nil {
			return res, fmt.Errorf("invalid jwks_uri: %w", err)
		}
		res.JwksURI = *uri
	}

	return res, nil
}

func NewRegistration(body io.Reader) (res Registration, err error) {
	var req ClientRegistrationRequest

	if err = json.NewDecoder(body).Decode(&req); err != nil {
		return
	}

	if res.Metadata, err = ParseMetadata(req.ClientMetadata); err != nil {
		return
	}

	res.SoftwareStatement = req.SoftwareStatement

	return res, nil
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
) error {
	requiresRedirection :=
		slices.Contains(grantTypes, string(oauth2.GrantTypeAuthorizationCode)) ||
			slices.Contains(grantTypes, string(oauth2.GrantTypeImplicit))

	if requiresRedirection && len(redirectURIs) == 0 {
		return errors.New(
			"redirect_uris is required for redirect-based grant types",
		)
	}

	return nil
}
