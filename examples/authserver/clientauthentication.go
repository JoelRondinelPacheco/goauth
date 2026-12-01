package authserver

import (
	"context"
	"goauth/oauth2"

	"goauth/client"
)

type ClientStore struct{}

func (s *ClientStore) FindByID(ctx context.Context, clientID string) (registered client.Registered, err *oauth2.ProtocolError) {
	err = oauth2.ErrorDescription(oauth2.ErrorServerError, "client authentication is not implemented")
	return
}

type BasicAuthenticator struct{}

func (a *BasicAuthenticator) Authenticate(
	ctx context.Context,
	request client.AuthenticationRequest,
	registered client.Registered,
) (err *oauth2.ProtocolError) {
	err = oauth2.ErrorDescription(oauth2.ErrorServerError, "client authentication is not implemented")
	return
}

var (
	_ client.Store         = (*ClientStore)(nil)
	_ client.Authenticator = (*BasicAuthenticator)(nil)
)
