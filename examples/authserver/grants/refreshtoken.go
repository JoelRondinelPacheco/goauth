package grants

import (
	"net/url"

	"goauth/auth"
	"goauth/authgrant"
	"goauth/client"
)

type RefreshTokenGrant struct {
	RefreshTokens RefreshTokenStore
	Tokens        TokenIssuer
}

func (h *RefreshTokenGrant) HandleGrantType(values url.Values, identity client.Identity) (authgrant.AccessTokenResponse, error) {
	request, protocolErr := authgrant.DecodeRefreshTokenTokenRequest(values)
	if protocolErr != nil {
		return nil, protocolErr
	}
	authorization, err := h.RefreshTokens.ValidateAndConsume(request, identity)
	if err != nil {
		return nil, err
	}
	return h.Tokens.Issue(authorization, true)
}

var _ auth.GrantTypeHandler = (*RefreshTokenGrant)(nil)
