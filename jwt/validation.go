package oauth2jwt

import (
	"errors"
	"time"
)

type ValidationCtx struct {
	AuthorizationServer string
	ResourceServer      string
	Leeway              time.Duration
}

// https://datatracker.ietf.org/doc/html/rfc9068#name-validating-jwt-access-token
func Validate(claims JWTClaims, header JWTHeader, ctx ValidationCtx) error {
	if header.Type() != "at+jwt" && header.Type() != "application/at+jwt" {
		return errors.New("todo err")
	}
	if header.Algoritm() == "none" {
		return errors.New("todo err")
	}

	if claims.Issuer() != ctx.AuthorizationServer {
		return errors.New("todo err")
	}

	if claims.Audience() != ctx.ResourceServer {
		return errors.New("todo err")
	}

	// TODO: check expiration time with leeway

	// TODO: if token is used as client auth o auth grant, check not before

	// TODO: add in ctx, max time, i.e. handle the token when has a long lifetime
	return nil
}
