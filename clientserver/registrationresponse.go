package clientserver

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"time"

	"goauth/client"
	"goauth/oauth2"
)

type registeredClient struct {
	present map[string]bool

	clientID              string
	clientSecret          string
	clientIDIssuedAt      time.Time
	clientSecretExpiresAt time.Time

	redirectURIs            []url.URL
	tokenEndpointAuthMethod string
	grantTypes              []string
	responseTypes           []string

	name      string
	clientURI url.URL
	logoURI   url.URL
	scope     string
	contacts  []string
	tosURI    url.URL
	policyURI url.URL

	jwksURI         url.URL
	jwks            json.RawMessage
	softwareID      string
	softwareVersion string
}

var _ RegisteredClient = (*registeredClient)(nil)

func (c *registeredClient) ClientID() (string, bool) {
	return c.clientID, c.present["client_id"]
}

func (c *registeredClient) ClientSecret() (string, bool) {
	return c.clientSecret, c.present["client_secret"]
}

func (c *registeredClient) ClientIDIssuedAt() (time.Time, bool) {
	return c.clientIDIssuedAt, c.present["client_id_issued_at"]
}

func (c *registeredClient) ClientSecretExpiresAt() (time.Time, bool) {
	return c.clientSecretExpiresAt, c.present["client_secret_expires_at"]
}

func (c *registeredClient) RedirectURIs() ([]url.URL, bool) {
	return slices.Clone(c.redirectURIs), c.present["redirect_uris"]
}

func (c *registeredClient) TokenEndpointAuthMethod() (string, bool) {
	return c.tokenEndpointAuthMethod, c.present["token_endpoint_auth_method"]
}

func (c *registeredClient) GrantTypes() ([]string, bool) {
	return slices.Clone(c.grantTypes), c.present["grant_types"]
}

func (c *registeredClient) ResponseTypes() ([]string, bool) {
	return slices.Clone(c.responseTypes), c.present["response_types"]
}

func (c *registeredClient) Name() (string, bool) {
	return c.name, c.present["client_name"]
}

func (c *registeredClient) ClientURI() (url.URL, bool) {
	return c.clientURI, c.present["client_uri"]
}

func (c *registeredClient) LogoURI() (url.URL, bool) {
	return c.logoURI, c.present["logo_uri"]
}

func (c *registeredClient) Scope() (string, bool) {
	return c.scope, c.present["scope"]
}

func (c *registeredClient) Contacts() ([]string, bool) {
	return slices.Clone(c.contacts), c.present["contacts"]
}

func (c *registeredClient) TosURI() (url.URL, bool) {
	return c.tosURI, c.present["tos_uri"]
}

func (c *registeredClient) PolicyURI() (url.URL, bool) {
	return c.policyURI, c.present["policy_uri"]
}

func (c *registeredClient) JwksURI() (url.URL, bool) {
	return c.jwksURI, c.present["jwks_uri"]
}

func (c *registeredClient) Jwks() (json.RawMessage, bool) {
	return slices.Clone(c.jwks), c.present["jwks"]
}

func (c *registeredClient) SoftwareID() (string, bool) {
	return c.softwareID, c.present["software_id"]
}

func (c *registeredClient) SoftwareVersion() (string, bool) {
	return c.softwareVersion, c.present["software_version"]
}

func DecodeClientRegistrationResponse(
	body io.Reader,
) (RegisteredClient, error) {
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

	var raw client.ClientRegistrationResponse
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}

	present := make(map[string]bool, len(fields))

	for key := range fields {
		present[key] = true
	}

	c, err := newRegisteredClient(raw, present)
	if err != nil {
		return nil, err
	}

	if err = c.validate(); err != nil {
		return nil, err
	}

	return c, nil
}

func newRegisteredClient(
	raw client.ClientRegistrationResponse,
	present map[string]bool,
) (c *registeredClient, err error) {
	c = &registeredClient{
		present:                 present,
		clientID:                raw.ClientID,
		clientSecret:            raw.ClientSecret,
		tokenEndpointAuthMethod: raw.TokenEndpointAuthMethod,
		grantTypes:              raw.GrantTypes,
		responseTypes:           raw.ResponseTypes,
		name:                    raw.Name,
		scope:                   raw.Scope,
		contacts:                raw.Contacts,
		jwks:                    raw.Jwks,
		softwareID:              raw.SoftwareID,
		softwareVersion:         raw.SoftwareVersion,
	}

	if present["client_id_issued_at"] {
		c.clientIDIssuedAt = time.Unix(raw.ClientIDIssuedAt, 0).UTC()
	}

	if present["client_secret_expires_at"] {
		if raw.ClientSecretExpiresAt == nil {
			return nil, errors.New("invalid client_secret_expires_at")
		}

		c.clientSecretExpiresAt = time.Unix(
			*raw.ClientSecretExpiresAt, 0,
		).UTC()
	}

	if raw.RedirectURIs != nil {
		c.redirectURIs = make([]url.URL, 0, len(raw.RedirectURIs))
	}

	var uri *url.URL

	for _, rawURI := range raw.RedirectURIs {
		if strings.Contains(rawURI, "#") {
			return nil, errors.New("redirect URI must not contain a fragment")
		}

		if uri, err = url.Parse(rawURI); err != nil {
			return nil, fmt.Errorf("invalid redirect URI: %w", err)
		}

		if err = oauth2.ValidateRedirectURI(*uri); err != nil {
			return nil, err
		}

		c.redirectURIs = append(c.redirectURIs, *uri)
	}

	if present["client_uri"] {
		if uri, err = url.Parse(raw.ClientURI); err != nil {
			return nil, fmt.Errorf("invalid client_uri: %w", err)
		}
		c.clientURI = *uri
	}

	if present["logo_uri"] {
		if uri, err = url.Parse(raw.LogoURI); err != nil {
			return nil, fmt.Errorf("invalid logo_uri: %w", err)
		}
		c.logoURI = *uri
	}

	if present["tos_uri"] {
		if uri, err = url.Parse(raw.TosURI); err != nil {
			return nil, fmt.Errorf("invalid tos_uri: %w", err)
		}
		c.tosURI = *uri
	}

	if present["policy_uri"] {
		if uri, err = url.Parse(raw.PolicyURI); err != nil {
			return nil, fmt.Errorf("invalid policy_uri: %w", err)
		}
		c.policyURI = *uri
	}

	if present["jwks_uri"] {
		if uri, err = url.Parse(raw.JwksURI); err != nil {
			return nil, fmt.Errorf("invalid jwks_uri: %w", err)
		}
		c.jwksURI = *uri
	}

	return c, nil
}

func (c *registeredClient) validate() error {
	if !c.present["client_id"] {
		return errors.New("missing client_id")
	}

	if c.clientID == "" {
		return errors.New("client_id must not be empty")
	}

	if c.present["client_secret"] {
		if c.clientSecret == "" {
			return errors.New("client_secret must not be empty")
		}

		if !c.present["client_secret_expires_at"] {
			return errors.New("missing client_secret_expires_at")
		}
	}

	if c.present["client_id_issued_at"] &&
		c.clientIDIssuedAt.Unix() < 0 {
		return errors.New("invalid client_id_issued_at")
	}

	if c.present["client_secret_expires_at"] &&
		c.clientSecretExpiresAt.Unix() < 0 {
		return errors.New("invalid client_secret_expires_at")
	}

	if err := client.ValidateGrantAndResponseTypes(
		c.grantTypes,
		c.responseTypes,
	); err != nil {
		return err
	}

	if err := client.ValidateRequiredRedirectURIs(
		c.grantTypes,
		c.redirectURIs,
	); err != nil {
		return err
	}

	if c.present["jwks"] && c.present["jwks_uri"] {
		return errors.New("jwks and jwks_uri are mutually exclusive")
	}

	return nil
}
