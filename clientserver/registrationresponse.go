package clientserver

import (
	"encoding/json"
	"io"
	"net/url"
	"slices"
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
) (RegisteredClient, *oauth2.ProtocolError) {
	var data json.RawMessage

	if err := json.NewDecoder(body).Decode(&data); err != nil {
		return nil, oauth2.ErrorDescription(oauth2.ErrorInvalidRequest, "invalid registration response JSON")
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, oauth2.ErrorDescription(oauth2.ErrorInvalidRequest, "expected JSON object")
	}

	if fields == nil {
		return nil, oauth2.ErrorDescription(oauth2.ErrorInvalidRequest, "expected JSON object")
	}

	var raw client.ClientRegistrationResponse
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, oauth2.ErrorDescription(oauth2.ErrorInvalidRequest, "invalid registration response metadata")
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
) (c *registeredClient, err *oauth2.ProtocolError) {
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
			return nil, oauth2.ErrorDescription(oauth2.ErrorInvalidRequest, "invalid client_secret_expires_at")
		}

		c.clientSecretExpiresAt = time.Unix(
			*raw.ClientSecretExpiresAt, 0,
		).UTC()
	}

	metadata, err := client.ParseMetadata(raw.ClientMetadata)
	if err != nil {
		return nil, err
	}
	c.redirectURIs = metadata.RedirectURIs
	c.clientURI = metadata.ClientURI
	c.logoURI = metadata.LogoURI
	c.tosURI = metadata.TosURI
	c.policyURI = metadata.PolicyURI
	c.jwksURI = metadata.JwksURI
	if !present["grant_types"] {
		c.grantTypes = []string{oauth2.GrantTypeAuthorizationCode}
	}
	if !present["response_types"] {
		c.responseTypes = []string{string(oauth2.ResponseTypeCode)}
	}
	if !present["token_endpoint_auth_method"] {
		c.tokenEndpointAuthMethod = string(oauth2.TokenEndpointAuthMethodClientSecretBasic)
	}

	return c, nil
}

func (c *registeredClient) validate() *oauth2.ProtocolError {
	if !c.present["client_id"] {
		return oauth2.ErrorDescription(oauth2.ErrorInvalidRequest, "missing client_id")
	}

	if c.clientID == "" {
		return oauth2.ErrorDescription(oauth2.ErrorInvalidRequest, "client_id must not be empty")
	}

	if c.present["client_secret"] {
		if c.clientSecret == "" {
			return oauth2.ErrorDescription(oauth2.ErrorInvalidRequest, "client_secret must not be empty")
		}

		if !c.present["client_secret_expires_at"] {
			return oauth2.ErrorDescription(oauth2.ErrorInvalidRequest, "missing client_secret_expires_at")
		}
	}

	if c.present["client_id_issued_at"] &&
		c.clientIDIssuedAt.Unix() < 0 {
		return oauth2.ErrorDescription(oauth2.ErrorInvalidRequest, "invalid client_id_issued_at")
	}

	if c.present["client_secret_expires_at"] &&
		c.clientSecretExpiresAt.Unix() < 0 {
		return oauth2.ErrorDescription(oauth2.ErrorInvalidRequest, "invalid client_secret_expires_at")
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
		return oauth2.ErrorDescription(oauth2.ErrorInvalidRequest, "jwks and jwks_uri are mutually exclusive")
	}

	return nil
}
