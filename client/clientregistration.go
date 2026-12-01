package client

import (
	"encoding/json"
	"net/url"
	"slices"

	"goauth/oauth2"
)

type ClientMetadata struct {
	RedirectURIs            []string `json:"redirect_uris,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	GrantTypes              []string `json:"grant_types,omitzero"`
	ResponseTypes           []string `json:"response_types,omitzero"`

	Name      string   `json:"client_name,omitempty"`
	ClientURI string   `json:"client_uri,omitempty"`
	LogoURI   string   `json:"logo_uri,omitempty"`
	Scope     string   `json:"scope,omitempty"`
	Contacts  []string `json:"contacts,omitempty"`
	TosURI    string   `json:"tos_uri,omitempty"`
	PolicyURI string   `json:"policy_uri,omitempty"`

	JwksURI         string          `json:"jwks_uri,omitempty"`
	Jwks            json.RawMessage `json:"jwks,omitempty"`
	SoftwareID      string          `json:"software_id,omitempty"`
	SoftwareVersion string          `json:"software_version,omitempty"`
}

type ClientRegistrationResponse struct {
	ClientMetadata

	ClientID              string `json:"client_id"`
	ClientSecret          string `json:"client_secret,omitempty"`
	ClientIDIssuedAt      int64  `json:"client_id_issued_at,omitempty"`
	ClientSecretExpiresAt *int64 `json:"client_secret_expires_at,omitempty"`
	SoftwareStatement     string `json:"software_statement,omitempty"`
}

type ClientRegistrationRequest struct {
	ClientMetadata
	SoftwareStatement string `json:"software_statement,omitempty"`
}

func ValidateGrantAndResponseTypes(
	grantTypes []string,
	responseTypes []string,
) *oauth2.ProtocolError {
	hasAuthorizationCode := slices.Contains(grantTypes, string(oauth2.GrantTypeAuthorizationCode))
	hasImplicit := slices.Contains(grantTypes, string(oauth2.GrantTypeImplicit))

	hasCode := slices.Contains(responseTypes, string(oauth2.ResponseTypeCode))
	hasToken := slices.Contains(responseTypes, string(oauth2.ResponseTypeToken))

	if hasAuthorizationCode != hasCode {
		return oauth2.ErrorDescription(string(oauth2.InvalidClientMetadata),
			"authorization_code grant type and code response type must be registered together",
		)
	}

	if hasImplicit != hasToken {
		return oauth2.ErrorDescription(string(oauth2.InvalidClientMetadata),
			"implicit grant type and token response type must be registered together",
		)
	}

	return nil
}

func ValidateJwks(jwksURI url.URL, jwks json.RawMessage) *oauth2.ProtocolError {
	if jwksURI.String() != "" && jwks != nil {
		return oauth2.ErrorDescription(string(oauth2.InvalidClientMetadata), "jwks and jwks_uri are mutually exclusive")
	}

	return nil
}

type ClientRegistrationError = oauth2.ProtocolError

func NewClientRegistrationError(code oauth2.ClientRegistrationErrorCode, description string) *oauth2.ProtocolError {
	return oauth2.ErrorDescription(string(code), description)
}
