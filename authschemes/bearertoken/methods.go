package bearertoken

import (
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

var bearerTokenPattern = regexp.MustCompile(
	`^[A-Za-z0-9._~+/-]+=*$`,
)

func ParseAuthorizationHeader(r *http.Request) (string, WWWAuthenticate) {
	var authorization string
	found := false

	for _, value := range r.Header.Values(headerAuthorization) {
		if !isBearerAuthorizationHeader(value) {
			continue
		}

		if found {
			return "", malformedRequest()
		}

		authorization = value
		found = true
	}

	if !found {
		return "", invalidRequestRes()
	}

	_, token, ok := strings.Cut(authorization, " ")
	if !ok {
		return "", malformedRequest()
	}

	token = strings.TrimLeft(token, " ")

	if !bearerTokenPattern.MatchString(token) {
		return "", malformedRequest()
	}

	return token, nil
}

func ParseFromFormEncodedBodyParam(r *http.Request) (string, WWWAuthenticate) {
	if r.Method == http.MethodGet {
		return "", malformedRequest()
	}

	contentType, _, err := mime.ParseMediaType(
		r.Header.Get(contentTypeHeader),
	)
	if err != nil || contentType != contentTypeForm {
		return "", malformedRequest()
	}

	if err = r.ParseForm(); err != nil {
		return "", malformedRequest()
	}

	values, ok := r.PostForm[accessTokenParam]
	if !ok {
		return "", invalidRequestRes()
	}

	if len(values) != 1 || values[0] == "" {
		return "", malformedRequest()
	}

	return values[0], nil
}

func ParseFromURIQueryParam(r *http.Request) (string, WWWAuthenticate) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return "", malformedRequest()
	}

	values, ok := query[accessTokenParam]
	if !ok {
		return "", invalidRequestRes()
	}

	if len(values) != 1 || values[0] == "" {
		return "", malformedRequest()
	}

	return values[0], nil
}
