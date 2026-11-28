package grants

import (
	"goauth/authgrant"
	"goauth/client"
	"goauth/jwtassertion"
	"goauth/oauth2"
)

type TokenIssuer interface {
	Issue(request authgrant.Request, issueRefreshToken bool) (authgrant.AccessTokenResponse, error)
	IssueFromCode(code oauth2.AuthorizationCode, issueRefreshToken bool) (authgrant.AccessTokenResponse, error)
}

type GrantAuthorizer interface {
	Authorize(identity client.Identity, grantType oauth2.GrantType, subject string, scope []string) (authgrant.Request, error)
}

type ResourceOwnerAuthenticator interface {
	Authenticate(username, password string) (subject string, err error)
}

type RefreshTokenStore interface {
	ValidateAndConsume(request authgrant.RefreshTokenTokenRequest, identity client.Identity) (authgrant.Request, error)
}

type AssertionValidator interface {
	Validate(request jwtassertion.GrantRequest, identity client.Identity) (authgrant.Request, error)
}
