package grants

import (
	"goauth/authgrant"
)

func codeAuthorization(r authgrant.Request) (res authgrant.AuthorizationResult, err error) {
	return
}

func issueTokenWithAuthCode(r authgrant.CodeTokenRequest) (res authgrant.AccessTokenResponse, err error) {
	// get client, code etc, generate token, send response etc
	return
}
