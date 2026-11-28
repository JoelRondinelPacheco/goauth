package grants

import (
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

func (h *JWTBearerGrant) HandleGrantType(values url.Values, identity client.Identity) (authgrant.AccessTokenResponse, error) {
	request, protocolErr := jwtassertion.DecodeGrantRequest(values)
	if protocolErr != nil {
		return nil, protocolErr
	}
	authorization, err := h.Assertions.Validate(request, identity)
	if err != nil {
		return nil, err
	}
	return h.Tokens.Issue(authorization, false)
}

var _ auth.GrantTypeHandler = (*JWTBearerGrant)(nil)
