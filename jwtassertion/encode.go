package jwtassertion

import (
	"net/url"
	"strings"
)

func EncodeGrantRequest(request GrantRequest) url.Values {
	values := url.Values{
		"grant_type": {request.GrantType()},
		"assertion":  {request.Assertion()},
	}
	if scope := request.Scope(); len(scope) > 0 {
		values.Set("scope", strings.Join(scope, " "))
	}
	return values
}

func EncodeClientAuthentication(request ClientAuthentication) url.Values {
	values := url.Values{
		"client_assertion_type": {request.ClientAssertionType()},
		"client_assertion":      {request.ClientAssertion()},
	}
	if request.ClientID() != "" {
		values.Set("client_id", request.ClientID())
	}
	return values
}
