package grants

import (
	"net/url"

	"goauth/auth"
	"goauth/authgrant"
	"goauth/client"
	"goauth/oauth2"
)

type ClientCredentialsGrant struct {
	Authorization GrantAuthorizer
	Tokens        TokenIssuer
}

func (h *ClientCredentialsGrant) HandleGrantType(values url.Values, identity client.Identity) (authgrant.AccessTokenResponse, *oauth2.ProtocolError) {
	request, protocolErr := authgrant.DecodeClientCredentialsTokenRequest(values)
	if protocolErr != nil {
		return nil, protocolErr
	}
	if !identity.Authenticated || identity.ClientID == "" {
		return nil, &oauth2.ProtocolError{Code: oauth2.ErrorInvalidClient}
	}
	if h.Authorization == nil || h.Tokens == nil {
		return nil, oauth2.ErrorDescription(oauth2.ErrorServerError, "grant dependencies are not configured")
	}
	authorization, err := h.Authorization.Authorize(identity, oauth2.GrantTypeClientCredentials, identity.ClientID, request.Scope())
	if err != nil {
		return nil, err
	}
	return h.Tokens.Issue(authorization, false)
}

var _ auth.GrantTypeHandler = (*ClientCredentialsGrant)(nil)
