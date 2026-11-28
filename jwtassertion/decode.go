package jwtassertion

import (
	"net/http"
	"net/url"
	"unicode/utf8"

	"goauth/authgrant"
	"goauth/oauth2"
)

func DecodeGrantRequest(values url.Values) (GrantRequest, *oauth2.ProtocolError) {
	if err := oauth2.ValidateParameters(values, "grant_type", "assertion"); err != nil {
		return nil, err
	}
	if values.Get("grant_type") != oauth2.GrantTypeJWTBearer {
		return nil, protocolError(oauth2.ErrorUnsupportedGrantType, "expected JWT bearer grant_type")
	}
	if err := validateAssertionParameter(values.Get("assertion"), "assertion"); err != nil {
		return nil, err
	}
	scope, err := oauth2.DecodeScope(values.Get("scope"))
	if err != nil {
		return nil, err
	}
	return &grantRequest{assertion: values.Get("assertion"), scope: scope}, nil
}

func DecodeClientAuthentication(values url.Values) (ClientAuthentication, *oauth2.ProtocolError) {
	if err := oauth2.ValidateParameters(values, "client_assertion_type", "client_assertion"); err != nil {
		return nil, err
	}
	if values.Get("client_assertion_type") != oauth2.ClientAssertionTypeJWTBearer {
		return nil, protocolError(oauth2.ErrorInvalidClient, "unsupported client_assertion_type")
	}
	if values.Get("client_secret") != "" {
		return nil, protocolError(oauth2.ErrorInvalidClient, "multiple client authentication methods")
	}
	if err := validateAssertionParameter(values.Get("client_assertion"), "client_assertion"); err != nil {
		return nil, err
	}
	return &clientAuthentication{assertion: values.Get("client_assertion"), clientID: values.Get("client_id")}, nil
}

func DecodeClientAuthenticationRequest(r *http.Request) (ClientAuthentication, *oauth2.ProtocolError) {
	values, err := authgrant.DecodeTokenRequest(r)
	if err != nil {
		return nil, err
	}
	if len(r.Header.Values("Authorization")) != 0 {
		return nil, protocolError(oauth2.ErrorInvalidClient, "multiple client authentication methods")
	}
	return DecodeClientAuthentication(values)
}

func validateAssertionParameter(value, name string) *oauth2.ProtocolError {
	if value == "" {
		return protocolError(oauth2.ErrorInvalidRequest, "missing "+name)
	}
	if !utf8.ValidString(value) {
		return protocolError(oauth2.ErrorInvalidRequest, name+" must be UTF-8")
	}
	return nil
}

func protocolError(code, description string) *oauth2.ProtocolError {
	return &oauth2.ProtocolError{Code: code, Description: description}
}
