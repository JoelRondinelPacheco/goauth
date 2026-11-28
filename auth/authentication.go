package auth

import (
	"context"

	"goauth/client"
)

func (s *AuthorizationServer) AuthenticateClient(
	ctx context.Context,
	request client.AuthenticationRequest,
) (identity client.Identity, err error) {
	return s.ClientAuthentication.Authenticate(ctx, request)
}
