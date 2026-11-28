package authserver

import (
	"context"

	"goauth/client"
)

type ClientStore struct{}

func (s *ClientStore) FindByID(ctx context.Context, clientID string) (registered client.Registered, err error) {
	return
}

type BasicAuthenticator struct{}

func (a *BasicAuthenticator) Authenticate(
	ctx context.Context,
	request client.AuthenticationRequest,
	registered client.Registered,
) (err error) {
	return
}

var (
	_ client.Store         = (*ClientStore)(nil)
	_ client.Authenticator = (*BasicAuthenticator)(nil)
)
