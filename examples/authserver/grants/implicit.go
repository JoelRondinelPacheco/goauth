package grants

import (
	"goauth/auth"
	"goauth/authgrant"
	"goauth/oauth2"
)

type ImplicitAuthorizationGrant struct {
	Tokens TokenIssuer
}

func (h *ImplicitAuthorizationGrant) HandleAuthorizationType(request authgrant.Request) (authgrant.AuthorizationResult, *oauth2.ProtocolError) {
	if request == nil {
		return authgrant.AuthorizationResult{}, oauth2.ErrorDescription(oauth2.ErrorInvalidRequest, "missing authorization request")
	}
	if h.Tokens == nil {
		return authgrant.AuthorizationResult{}, oauth2.ErrorDescription(oauth2.ErrorServerError, "grant dependencies are not configured")
	}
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
	return response.ToResult(), nil
}

var _ auth.AuthorizationTypeHandler = (*ImplicitAuthorizationGrant)(nil)
