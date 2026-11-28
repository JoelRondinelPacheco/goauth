package authcode

import (
	"goauth/authgrant"
	"goauth/client"
	"goauth/oauth2"
)

type Generator interface {
	Generate() (string, error)
}

type Store interface {
	Save(code oauth2.AuthorizationCode) error
	ValidateAndConsume(request authgrant.CodeTokenRequest, identity client.Identity) (oauth2.AuthorizationCode, error)
}
