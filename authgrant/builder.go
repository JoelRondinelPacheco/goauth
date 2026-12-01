package authgrant

import (
	"net/url"

	"goauth/oauth2"
)

func validateBuilderRedirectURI(uri url.URL) *oauth2.ProtocolError {
	if uri.String() == "" {
		return nil
	}
	return oauth2.ValidateRedirectURI(uri)
}
