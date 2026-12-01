// Package auth todo description
package auth

import (
	"maps"
	"net/http"
	"net/url"
	"slices"

	"goauth/authgrant"
	"goauth/client"
	"goauth/oauth2"
)

type TokenEndpoint struct {
	URL         url.URL
	AuthMethods []oauth2.TokenEndpointAuthMethod
	// Firma soportada para el token que usa el cliente para authenticarse, no del access token issued
	AuthSigningAlgValues []string // Should support RS256
	GrantTypes           map[oauth2.GrantType]GrantTypeHandler
}

type AuthorizationEndpoint struct {
	URL url.URL // TODO validaciones
	// TODO: response type esta relacione a grant types, verificar
	ResponseTypes map[string]AuthorizationTypeHandler
	ResponseModes []oauth2.ResponseMode
}
type AuthorizationTypeHandler interface {
	HandleAuthorizationType(r authgrant.Request) (authgrant.AuthorizationResult, *oauth2.ProtocolError)
}

type GrantTypeHandler interface {
	HandleGrantType(r url.Values, identity client.Identity) (authgrant.AccessTokenResponse, *oauth2.ProtocolError)
}

type RegistrationEndpoint interface {
	URL() url.URL
	Handler(w http.ResponseWriter, r *http.Request)
}

type AuthorizationServer struct {
	Issuer                string
	AuthorizationEndpoint AuthorizationEndpoint
	TokenEndpoint         TokenEndpoint
	ClientAuthentication  client.AuthenticationService
	// JwksURI url.URL
	RegistrationEndpoint RegistrationEndpoint
}

type AuthorizationServerBuilder struct {
	issuer                 string
	authorizationEndpoint  string
	responseTypesSupported map[oauth2.ResponseType]AuthorizationTypeHandler
	tokenEndpoint          string
	grantTypesSupported    map[oauth2.GrantType]GrantTypeHandler
	registrationEndpoint   RegistrationEndpoint
	clientAuthentication   client.AuthenticationService
}

func NewAuthServerBuilder() *AuthorizationServerBuilder {
	return &AuthorizationServerBuilder{
		responseTypesSupported: make(map[oauth2.ResponseType]AuthorizationTypeHandler),
		grantTypesSupported:    make(map[oauth2.GrantType]GrantTypeHandler),
	}
}

func (b *AuthorizationServerBuilder) Issuer(issuer string) *AuthorizationServerBuilder {
	b.issuer = issuer
	return b
}

func (b *AuthorizationServerBuilder) AuthorizationEndpoint(authEndpointr string) *AuthorizationServerBuilder {
	b.authorizationEndpoint = authEndpointr
	return b
}

func (b *AuthorizationServerBuilder) TokenEndpoint(endpoint string) *AuthorizationServerBuilder {
	b.tokenEndpoint = endpoint
	return b
}

func (b *AuthorizationServerBuilder) ClientAuthentication(service client.AuthenticationService) *AuthorizationServerBuilder {
	b.clientAuthentication = service
	return b
}

func (b *AuthorizationServerBuilder) ResponseTypeSupported(response oauth2.ResponseType, handler AuthorizationTypeHandler) *AuthorizationServerBuilder {
	if b.responseTypesSupported == nil {
		b.responseTypesSupported = make(map[oauth2.ResponseType]AuthorizationTypeHandler)
	}
	b.responseTypesSupported[response] = handler
	return b
}

func (b *AuthorizationServerBuilder) GrantTypeSupported(response oauth2.GrantType, handler GrantTypeHandler) *AuthorizationServerBuilder {
	if b.grantTypesSupported == nil {
		b.grantTypesSupported = make(map[oauth2.GrantType]GrantTypeHandler)
	}
	b.grantTypesSupported[response] = handler
	return b
}

func (b *AuthorizationServerBuilder) RegistrationEndpoint(endpoint RegistrationEndpoint) *AuthorizationServerBuilder {
	b.registrationEndpoint = endpoint
	return b
}

func (b *AuthorizationServerBuilder) Build() (res AuthorizationServer, err *oauth2.ProtocolError) {
	if _, err = oauth2.ParseIssuerURI(b.issuer); err != nil {
		return
	}
	_, authCodeGrant := b.grantTypesSupported[oauth2.GrantTypeAuthorizationCode]
	_, implicitGrant := b.grantTypesSupported[oauth2.GrantTypeImplicit]
	_, codeResponse := b.responseTypesSupported[oauth2.ResponseTypeCode]
	_, tokenResponse := b.responseTypesSupported[oauth2.ResponseTypeToken]
	if authCodeGrant != codeResponse || (implicitGrant && !tokenResponse) {
		return res, oauth2.ErrorDescription(oauth2.ErrorInvalidRequest, "inconsistent grant types and response types")
	}
	if len(b.responseTypesSupported) > 0 && b.authorizationEndpoint == "" {
		return res, oauth2.ErrorDescription(oauth2.ErrorInvalidRequest, "missing authorization endpoint")
	}
	needsTokenEndpoint := codeResponse
	for grant, handler := range b.grantTypesSupported {
		if grant == "" || handler == nil {
			return res, oauth2.ErrorDescription(oauth2.ErrorInvalidRequest, "grant type and handler are required")
		}
		if grant != oauth2.GrantTypeImplicit {
			needsTokenEndpoint = true
		}
	}
	for response, handler := range b.responseTypesSupported {
		if response == "" || handler == nil {
			return res, oauth2.ErrorDescription(oauth2.ErrorInvalidRequest, "response type and handler are required")
		}
	}
	if b.tokenEndpoint == "" && (needsTokenEndpoint || !tokenResponse) {
		return res, oauth2.ErrorDescription(oauth2.ErrorInvalidRequest, "missing token endpoint")
	}
	var authorizationURL, tokenURL url.URL
	if b.authorizationEndpoint != "" {
		if authorizationURL, err = oauth2.ParseEndpointURI(b.authorizationEndpoint); err != nil {
			return
		}
	}
	if b.tokenEndpoint != "" {
		if tokenURL, err = oauth2.ParseEndpointURI(b.tokenEndpoint); err != nil {
			return
		}
	}
	if b.registrationEndpoint != nil {
		uri := b.registrationEndpoint.URL()
		if _, err = oauth2.ParseEndpointURI(uri.String()); err != nil {
			return
		}
	}

	responseTypes := make(map[string]AuthorizationTypeHandler, len(b.responseTypesSupported))
	for responseType, handler := range b.responseTypesSupported {
		responseTypes[string(responseType)] = handler
	}

	authMethods := make([]oauth2.TokenEndpointAuthMethod, 0, len(b.clientAuthentication.Methods))
	for method := range b.clientAuthentication.Methods {
		authMethods = append(authMethods, method)
	}
	slices.Sort(authMethods)

	authentication := b.clientAuthentication
	authentication.Methods = maps.Clone(authentication.Methods)
	res = AuthorizationServer{
		Issuer: b.issuer,
		AuthorizationEndpoint: AuthorizationEndpoint{
			URL:           authorizationURL,
			ResponseTypes: responseTypes,
		},
		TokenEndpoint: TokenEndpoint{
			URL:         tokenURL,
			AuthMethods: authMethods,
			GrantTypes:  maps.Clone(b.grantTypesSupported),
		},
		ClientAuthentication: authentication,
		RegistrationEndpoint: b.registrationEndpoint,
	}

	return
}
