package authgrant

import (
	"net/url"
	"unicode/utf8"

	"goauth/oauth2"
)

func validateBuilderScopes(scopes []string) error {
	for _, scope := range scopes {
		if !scopeTokenPattern.MatchString(scope) {
			return buildError(ErrorInvalidScope, "malformed scope")
		}
	}
	return nil
}

func validateBuilderStrings(values ...string) error {
	for _, value := range values {
		if !utf8.ValidString(value) {
			return buildError(ErrorInvalidRequest, "values must be UTF-8")
		}
	}
	return nil
}

func validateBuilderRedirectURI(uri url.URL) error {
	if uri.String() == "" {
		return nil
	}
	if err := oauth2.ValidateRedirectURI(uri); err != nil {
		return buildError(ErrorInvalidRequest, "invalid redirect_uri")
	}
	return validateBuilderStrings(uri.String())
}

func buildError(code, description string) *ProtocolError {
	return &ProtocolError{
		Code:        code,
		Description: description,
	}
}
