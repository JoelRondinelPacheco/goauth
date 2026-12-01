package grants

import (
	"goauth/oauth2"
	"net/url"

	"goauth/auth"
	"goauth/authgrant"
	"goauth/client"
)

type RefreshTokenGrant struct {
	RefreshTokens RefreshTokenStore
	Tokens        TokenIssuer
}

func (h *RefreshTokenGrant) HandleGrantType(values url.Values, identity client.Identity) (authgrant.AccessTokenResponse, *oauth2.ProtocolError) {
	request, protocolErr := authgrant.DecodeRefreshTokenTokenRequest(values)
	if protocolErr != nil {
		return nil, protocolErr
	}
	if h.RefreshTokens == nil || h.Tokens == nil {
		return nil, oauth2.ErrorDescription(oauth2.ErrorServerError, "grant dependencies are not configured")
	}
	authorization, err := h.RefreshTokens.ValidateAndConsume(request, identity)
	if err != nil {
		return nil, err
	}
	return h.Tokens.Issue(authorization, true)
}

var _ auth.GrantTypeHandler = (*RefreshTokenGrant)(nil)
