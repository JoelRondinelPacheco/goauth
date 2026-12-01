package auth

import (
	"context"
	"goauth/oauth2"

	"goauth/client"
)

func (s *AuthorizationServer) AuthenticateClient(
	ctx context.Context,
	request client.AuthenticationRequest,
) (identity client.Identity, err *oauth2.ProtocolError) {
	return s.ClientAuthentication.Authenticate(ctx, request)
}
