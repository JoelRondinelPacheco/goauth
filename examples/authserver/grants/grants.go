// package grants todo description
package grants

import (
	"database/sql"
	"net/url"

	"goauth/auth"
	"goauth/authgrant"
)

type AuthorizationCodeGrant struct {
	DB *sql.DB
}

var (
	_ auth.GrantTypeHandler         = (*AuthorizationCodeGrant)(nil)
	_ auth.AuthorizationTypeHandler = (*AuthorizationCodeGrant)(nil)
)

func (h *AuthorizationCodeGrant) HandleAuthorizationType(request authgrant.Request) (res authgrant.AuthorizationResult, err error) {
	// get client, check redirect url
	// gen and save code etc
	return codeAuthorization(request)
}

func (h *AuthorizationCodeGrant) HandleGrantType(r url.Values) (res authgrant.AccessTokenResponse, err error) {
	// TODO: verify auth type, query code, create tor authgrant.TokenRequest
	var tokenReq authgrant.CodeTokenRequest
	if tokenReq, err = authgrant.DecodeCodeTokenRequest(r); err != nil {
		return
	}

	return issueTokenWithAuthCode(tokenReq)
}

type ImplicitAuthorizationGrant struct {
	DB *sql.DB
}

var _ auth.AuthorizationTypeHandler = (*ImplicitAuthorizationGrant)(nil)

func (h *ImplicitAuthorizationGrant) HandleAuthorizationType(request authgrant.Request) (res authgrant.AuthorizationResult, err error) {
	return implicitAuthorization(request)
}
