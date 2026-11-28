package authgrant

import (
	"net/url"

	"goauth/oauth2"
)

func validateBuilderRedirectURI(uri url.URL) *oauth2.ProtocolError {
	// TODO: check if empty string is allowed in callers
	if uri.String() == "" {
		return nil
	}
	if err := oauth2.ValidateRedirectURI(uri); err != nil {
		// TODO: add internal error?
		err.Code = oauth2.ErrorInvalidRequest
		return err
	}
	return oauth2.ValidateUTF8Strings(uri.String())
}
