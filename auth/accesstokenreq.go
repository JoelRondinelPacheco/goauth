package auth

import (
	"fmt"
	"net/url"

	"goauth/oauth2"
)

// Build access token request from http request
func BuildAccessTokenRequest(values oauth2.Values) (req oauth2.AccessTokenRequest, err error) {
	var grantType oauth2.GrantType
	var redirectURI url.URL
	for _, name := range oauth2.AccessTokenRequestParameters {
		if _, ok := values[name]; !ok {
			err = fmt.Errorf("token parameter %s must be in body", name)
			return
		}
	}

	// TODO check if single value is needed
	if err = oauth2.SingleValuesMap(values, oauth2.AccessTokenRequestParameters...); err != nil {
		return
	}

	if grantType, err = oauth2.ParseGrantType(values.Get("grant_type")); err != nil {
		err = oauth2.ProtocolErrorCode("unsupported_grant_type")
		return
	}
	builder := oauth2.NewAccessTokenRequestBuilder().
		GrantType(grantType).
		Code(values.Get("code")).
		Username(values.Get("username")).
		Password(values.Get("password")).
		Scope(values.Get("scope")).
		ClientID(values.Get("client_id")).
		RefreshToken(values.Get("refresh_token")).
		Resource(values.Get("resource"))

	if rawRedirect := values.Get("redirect_uri"); rawRedirect != "" {
		if redirectURI, err = oauth2.ParseRedirectURI(rawRedirect); err != nil {
			return
		}
		builder.RedirectionURI(redirectURI)
	}

	req, err = builder.BuildFromRequest()
	return
}
