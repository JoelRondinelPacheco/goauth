package oauth2

import (
	"encoding/json"
	"errors"
	"net/url"
	"slices"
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
}

type ClientRegistrationRequest struct {
	ClientMetadata
	SoftwareStatement string `json:"software_statement,omitempty"`
}

func ValidateGrantAndResponseTypes(
	grantTypes []string,
	responseTypes []string,
) error {
	hasAuthorizationCode := slices.Contains(grantTypes, string(GrantTypeAuthorizationCode))
	hasImplicit := slices.Contains(grantTypes, string(GrantTypeImplicit))

	hasCode := slices.Contains(responseTypes, string(ResponseTypeCode))
	hasToken := slices.Contains(responseTypes, string(ResponseTypeToken))

	if hasAuthorizationCode != hasCode {
		return errors.New(
			"authorization_code grant type and code response type must be registered together",
		)
	}

	if hasImplicit != hasToken {
		return errors.New(
			"implicit grant type and token response type must be registered together",
		)
	}

	return nil
}

func ValidateRequiredRedirectURIs(
	grantTypes []string,
	redirectURIs []url.URL,
) error {
	requiresRedirection :=
		slices.Contains(grantTypes, string(GrantTypeAuthorizationCode)) ||
			slices.Contains(grantTypes, string(GrantTypeImplicit))

	if requiresRedirection && len(redirectURIs) == 0 {
		return errors.New(
			"redirect_uris is required for redirect-based grant types",
		)
	}

	return nil
}

func ValidateJwks(jwksURI url.URL, jwks json.RawMessage) error {
	if jwksURI.String() != "" && jwks != nil {
		return errors.New("jwks and jwks_uri are mutually exclusive")
	}

	return nil
}

type ClientRegistrationError struct {
	Code        ClientRegistrationErrorCode `json:"error"`
	Description string                      `json:"error_description,omitempty"`
}

var _ error = (*ClientRegistrationError)(nil)

func (e *ClientRegistrationError) Error() string {
	if e.Description == "" {
		return string(e.Code)
	}

	return string(e.Code) + ": " + e.Description
}

func NewClientRegistrationError(
	code ClientRegistrationErrorCode,
	description string,
) *ClientRegistrationError {
	return &ClientRegistrationError{
		Code:        code,
		Description: description,
	}
}
