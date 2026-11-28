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

func (h *ResourceOwnerPasswordGrant) HandleGrantType(values url.Values, identity client.Identity) (authgrant.AccessTokenResponse, error) {
	request, protocolErr := authgrant.DecodeResourceOwnerTokenRequest(values)
	if protocolErr != nil {
		return nil, protocolErr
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
