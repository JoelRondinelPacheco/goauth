package client

import (
	"context"
	"net/url"

	"goauth/oauth2"
)

type Store interface {
	FindByID(ctx context.Context, clientID string) (Registered, *oauth2.ProtocolError)
}

type AuthenticationRequest struct {
	Authorization []string
	Parameters    url.Values
}

type Authenticator interface {
	Authenticate(
		ctx context.Context,
		request AuthenticationRequest,
		client Registered,
	) *oauth2.ProtocolError
}

type AuthenticationService struct {
	Clients Store
	Methods map[oauth2.TokenEndpointAuthMethod]Authenticator
}

type Identity struct {
	ClientID      string
	Method        oauth2.TokenEndpointAuthMethod
	Authenticated bool
}

func (s *AuthenticationService) Authenticate(
	ctx context.Context,
	request AuthenticationRequest,
) (identity Identity, err *oauth2.ProtocolError) {
	err = oauth2.ErrorDescription(oauth2.ErrorServerError, "client authentication is not implemented")
	return
}
