package authcode

import (
	"goauth/authgrant"
	"goauth/client"
	"goauth/oauth2"
)

type Generator interface {
	Generate() (string, *oauth2.ProtocolError)
}

type Store interface {
	Save(code oauth2.AuthorizationCode) *oauth2.ProtocolError
	ValidateAndConsume(request authgrant.CodeTokenRequest, identity client.Identity) (oauth2.AuthorizationCode, *oauth2.ProtocolError)
}
