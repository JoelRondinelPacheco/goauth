// Package auth provides impl of oaut2 for authorization servers
package auth

import (
	"fmt"
	"net/http"
	"net/url"

	"goauth/authgrant"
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
	HandleAuthorizationType(r authgrant.Request) (authgrant.AuthorizationResult, error)
}

type GrantTypeHandler interface {
	HandleGrantType(r url.Values) (authgrant.AccessTokenResponse, error)
}

type RegistrationEndpoint interface {
	URL() url.URL
	Handler(w http.ResponseWriter, r *http.Request)
}

type AuthorizationServer struct {
	Issuer                string
	AuthorizationEndpoint AuthorizationEndpoint
	TokenEndpoint         TokenEndpoint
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
}

func NewAuthServerBuilder() *AuthorizationServerBuilder {
	return &AuthorizationServerBuilder{
		responseTypesSupported: make(map[oauth2.ResponseType]AuthorizationTypeHandler),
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

func (b *AuthorizationServerBuilder) ResponseTypeSupported(response oauth2.ResponseType, handler AuthorizationTypeHandler) *AuthorizationServerBuilder {
	b.responseTypesSupported[response] = handler
	return b
}

func (b *AuthorizationServerBuilder) GrantTypeSupported(response oauth2.GrantType, handler GrantTypeHandler) *AuthorizationServerBuilder {
	b.grantTypesSupported[response] = handler
	return b
}

func (b *AuthorizationServerBuilder) RegistrationEndpoint(endpoint RegistrationEndpoint) *AuthorizationServerBuilder {
	b.registrationEndpoint = endpoint
	return b
}

// TODO: check builder impl
func (b *AuthorizationServerBuilder) Build() (res AuthorizationServer, err error) {
	if b.issuer == "" {
		err = fmt.Errorf("missing issuer")
		return
	}

	_, authCodeGrant := b.grantTypesSupported[oauth2.GrantTypeAuthorizationCode]
	_, implicitGrant := b.grantTypesSupported[oauth2.GrantTypeImplicit]
	shouldHaveAuthEndpoint := authCodeGrant || implicitGrant
	if shouldHaveAuthEndpoint && b.authorizationEndpoint == "" {
		err = fmt.Errorf("missing auth endpoint")
		return
	}
	// TODO: check if ok
	// i.e. check what values are needed
	if shouldHaveAuthEndpoint && len(b.responseTypesSupported) == 0 {
		err = fmt.Errorf("missing response responseTypesSupported")
		return
	}
	missingTokenEndpoint := b.tokenEndpoint == ""
	onlyImplicitGrantSupported := len(b.grantTypesSupported) == 1 && implicitGrant
	if missingTokenEndpoint && !onlyImplicitGrantSupported {
		err = fmt.Errorf("missing token endpoint")
		return
	}

	// TODO Check and complete builder validations
	return
}
