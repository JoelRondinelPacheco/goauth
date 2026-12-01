package grants

import (
	"goauth/authgrant"
	"goauth/client"
	"goauth/jwtassertion"
	"goauth/oauth2"
)

type TokenIssuer interface {
	Issue(request authgrant.Request, issueRefreshToken bool) (authgrant.AccessTokenResponse, *oauth2.ProtocolError)
	IssueFromCode(code oauth2.AuthorizationCode, issueRefreshToken bool) (authgrant.AccessTokenResponse, *oauth2.ProtocolError)
}

type GrantAuthorizer interface {
	Authorize(identity client.Identity, grantType oauth2.GrantType, subject string, scope []string) (authgrant.Request, *oauth2.ProtocolError)
}

type ResourceOwnerAuthenticator interface {
	Authenticate(username, password string) (subject string, err *oauth2.ProtocolError)
}

type RefreshTokenStore interface {
	ValidateAndConsume(request authgrant.RefreshTokenTokenRequest, identity client.Identity) (authgrant.Request, *oauth2.ProtocolError)
}

type AssertionValidator interface {
	Validate(request jwtassertion.GrantRequest, identity client.Identity) (authgrant.Request, *oauth2.ProtocolError)
}
