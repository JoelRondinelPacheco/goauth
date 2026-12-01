package grants

import (
	"goauth/oauth2"
	"net/url"

	"goauth/auth"
	"goauth/authgrant"
	"goauth/client"
	"goauth/jwtassertion"
)

type JWTBearerGrant struct {
	Assertions AssertionValidator
	Tokens     TokenIssuer
}

func (h *JWTBearerGrant) HandleGrantType(values url.Values, identity client.Identity) (authgrant.AccessTokenResponse, *oauth2.ProtocolError) {
	request, protocolErr := jwtassertion.DecodeGrantRequest(values)
	if protocolErr != nil {
		return nil, protocolErr
	}
	if h.Assertions == nil || h.Tokens == nil {
		return nil, oauth2.ErrorDescription(oauth2.ErrorServerError, "grant dependencies are not configured")
	}
	authorization, err := h.Assertions.Validate(request, identity)
	if err != nil {
		return nil, err
	}
	return h.Tokens.Issue(authorization, false)
}

var _ auth.GrantTypeHandler = (*JWTBearerGrant)(nil)
