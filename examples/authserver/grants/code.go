package grants

import (
	"net/url"
	"time"

	"goauth/auth"
	"goauth/authgrant"
	"goauth/client"
	"goauth/examples/authserver/authcode"
	"goauth/oauth2"
)

type AuthorizationCodeGrant struct {
	Codes        authcode.Store
	Generator    authcode.Generator
	Tokens       TokenIssuer
	CodeLifetime time.Duration
}

var (
	_ auth.GrantTypeHandler         = (*AuthorizationCodeGrant)(nil)
	_ auth.AuthorizationTypeHandler = (*AuthorizationCodeGrant)(nil)
)

func (h *AuthorizationCodeGrant) HandleAuthorizationType(request authgrant.Request) (authgrant.AuthorizationResult, *oauth2.ProtocolError) {
	if request == nil {
		return authgrant.AuthorizationResult{}, oauth2.ErrorDescription(oauth2.ErrorInvalidRequest, "missing authorization request")
	}
	if h.Generator == nil || h.Codes == nil {
		return authgrant.AuthorizationResult{}, oauth2.ErrorDescription(oauth2.ErrorServerError, "grant dependencies are not configured")
	}
	rawCode, err := h.Generator.Generate()
	if err != nil {
		return authgrant.AuthorizationResult{}, err
	}
	code, err := oauth2.NewAuthCodeBuilder().
		Code(rawCode).
		ClientID(request.ClientID()).
		RedirectURI(request.RedirectURI()).
		Scope(request.Scope()).
		ExpiresAt(time.Now().Add(h.CodeLifetime)).
		Build()
	if err != nil {
		return authgrant.AuthorizationResult{}, err
	}
	response, protocolErr := authgrant.NewCodeResponseBuilder().
		Code(code.Code()).
		State(request.State()).
		Build()
	if protocolErr != nil {
		return authgrant.AuthorizationResult{}, protocolErr
	}
	if err := h.Codes.Save(code); err != nil {
		return authgrant.AuthorizationResult{}, err
	}
	return response.ToResult(), nil
}

func (h *AuthorizationCodeGrant) HandleGrantType(values url.Values, identity client.Identity) (authgrant.AccessTokenResponse, *oauth2.ProtocolError) {
	request, err := authgrant.DecodeCodeTokenRequest(values)
	if err != nil {
		return nil, err
	}
	if h.Codes == nil || h.Tokens == nil {
		return nil, oauth2.ErrorDescription(oauth2.ErrorServerError, "grant dependencies are not configured")
	}
	code, errCode := h.Codes.ValidateAndConsume(request, identity)
	if errCode != nil {
		return nil, errCode
	}
	return h.Tokens.IssueFromCode(code, true)
}
