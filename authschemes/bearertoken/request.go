// Package bearertoken todo description
package bearertoken

import (
	"net/http"
	"net/url"
	"strings"
)

type Request struct {
	Method string
	Token  string
}

func ParseRequest(
	r *http.Request,
	supportedMethods map[string]bool,
) (res Request, failure WWWAuthenticate) {
	requested, failure := requestedMethods(r)
	if failure != nil {
		return
	}

	if len(requested) == 0 {
		return res, invalidRequestRes()
	}

	if len(requested) > 1 {
		return res, malformedRequest()
	}

	method := requested[0]

	if !supportedMethods[method] {
		return res, invalidRequestRes()
	}

	var token string

	switch method {
	case MethodAuthorizationRequestHeader:
		token, failure = ParseAuthorizationHeader(r)

	case MethodFormEncodedBodyParameter:
		token, failure = ParseFromFormEncodedBodyParam(r)

	case MethodURIQueryParameter:
		token, failure = ParseFromURIQueryParam(r)

	default:
		return res, invalidRequestRes()
	}

	if failure != nil {
		return
	}

	return Request{
		Method: method,
		Token:  token,
	}, nil
}

func requestedMethods(r *http.Request) ([]string, WWWAuthenticate) {
	res := make([]string, 0, 3)

	for _, value := range r.Header.Values(headerAuthorization) {
		if isBearerAuthorizationHeader(value) {
			res = append(res, MethodAuthorizationRequestHeader)
			break
		}
	}

	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, malformedRequest()
	}

	if err = r.ParseForm(); err != nil {
		return nil, malformedRequest()
	}

	if _, ok := r.PostForm[accessTokenParam]; ok {
		res = append(res, MethodFormEncodedBodyParameter)
	}

	if _, ok := query[accessTokenParam]; ok {
		res = append(res, MethodURIQueryParameter)
	}

	return res, nil
}

func isBearerAuthorizationHeader(value string) bool {
	scheme, _, _ := strings.Cut(value, " ")
	return strings.EqualFold(scheme, TokenTypeBearer)
}
