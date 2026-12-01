package grants

import (
	"net/url"

	"goauth/auth"
	"goauth/authgrant"
	"goauth/client"
	"goauth/oauth2"
)

type ResourceOwnerPasswordGrant struct {
	ResourceOwners ResourceOwnerAuthenticator
	Authorization  GrantAuthorizer
	Tokens         TokenIssuer
}

func (h *ResourceOwnerPasswordGrant) HandleGrantType(values url.Values, identity client.Identity) (authgrant.AccessTokenResponse, *oauth2.ProtocolError) {
	request, protocolErr := authgrant.DecodeResourceOwnerTokenRequest(values)
	if protocolErr != nil {
		return nil, protocolErr
	}
	if h.ResourceOwners == nil || h.Authorization == nil || h.Tokens == nil {
		return nil, oauth2.ErrorDescription(oauth2.ErrorServerError, "grant dependencies are not configured")
	}
	subject, err := h.ResourceOwners.Authenticate(request.Username(), request.Password())
	if err != nil {
		return nil, err
	}
	authorization, err := h.Authorization.Authorize(identity, oauth2.GrantTypePassword, subject, request.Scope())
	if err != nil {
		return nil, err
	}
	return h.Tokens.Issue(authorization, true)
}

var _ auth.GrantTypeHandler = (*ResourceOwnerPasswordGrant)(nil)
