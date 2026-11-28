package grants

import (
	"strconv"
	"time"

	"goauth/auth"
	"goauth/authgrant"
	"goauth/oauth2"
)

type ImplicitAuthorizationGrant struct {
	Tokens TokenIssuer
}

func (h *ImplicitAuthorizationGrant) HandleAuthorizationType(request authgrant.Request) (authgrant.AuthorizationResult, error) {
	token, err := h.Tokens.Issue(request, false)
	if err != nil {
		return authgrant.AuthorizationResult{}, err
	}
	if token == nil {
		return authgrant.AuthorizationResult{}, &oauth2.ProtocolError{Code: oauth2.ErrorServerError}
	}
	scope, protocolErr := oauth2.DecodeScope(token.Scope())
	if protocolErr != nil {
		return authgrant.AuthorizationResult{}, protocolErr
	}
	response, protocolErr := authgrant.NewImplicitResponseBuilder().
		AccessToken(token.AcessToken()).
		TokenType(token.TokenType()).
		ExpiresIn(token.ExpiresIn()).
		Scopes(scope).
		State(request.State()).
		Build()
	if protocolErr != nil {
		return authgrant.AuthorizationResult{}, protocolErr
	}
	result := response.ToResult()
	result.Parameters.Set("expires_in", strconv.FormatInt(int64(token.ExpiresIn()/time.Second), 10))
	return result, nil
}

var _ auth.AuthorizationTypeHandler = (*ImplicitAuthorizationGrant)(nil)
