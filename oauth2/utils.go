package oauth2

import (
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

type Values map[string][]string

func (v Values) Get(key string) string {
	vs := v[key]
	if len(vs) == 0 {
		return ""
	}
	return vs[0]
}

// https://www.rfc-editor.org/info/rfc6749/#section-3.1.2
func ValidateRedirectURI(uri url.URL) *ProtocolError {
	if !uri.IsAbs() {
		return ErrorDescription(ErrorInvalidRequest, "redirect URI must be absolute")
	}
	if uri.Fragment != "" || uri.RawFragment != "" {
		return ErrorDescription(ErrorInvalidRequest, "redirect URI must not contain a fragment component")
	}
	if _, err := url.Parse(uri.String()); err != nil {
		return ErrorDescription(ErrorInvalidRequest, "invalid redirect URI")
	}
	if (uri.Scheme == "https" || uri.Scheme == "http") && (uri.Hostname() == "" || uri.Opaque != "") {
		return ErrorDescription(ErrorInvalidRequest, "HTTP redirect URI must have a host")
	}
	if _, err := url.ParseQuery(uri.RawQuery); err != nil {
		return ErrorDescription(ErrorInvalidRequest, "invalid redirect URI query component")
	}
	return ValidateUTF8Strings(uri.String())
}

func SingleValues(values url.Values, names ...string) *ProtocolError {
	return SingleValuesMap(values, names...)
}

func SingleValuesMap(values map[string][]string, names ...string) *ProtocolError {
	for _, name := range names {
		if len(values[name]) > 1 {
			return ErrorDescription(ErrorInvalidRequest, "duplicate parameter "+name)
		}
	}
	return nil
}

func ParseRedirectURI(value string) (url.URL, *ProtocolError) {
	if err := ValidateUTF8Strings(value); err != nil {
		return url.URL{}, err
	}
	if strings.Contains(value, "#") {
		return url.URL{}, ErrorDescription(ErrorInvalidRequest, "redirect URI must not contain a fragment component")
	}
	uri, err := url.Parse(value)
	if err != nil {
		return url.URL{}, ErrorDescription(ErrorInvalidRequest, "invalid redirect URI")
	}
	if err := ValidateRedirectURI(*uri); err != nil {
		return url.URL{}, err
	}
	return *uri, nil
}

func ParseHTTPURI(value string) (url.URL, *ProtocolError) {
	uri, err := url.Parse(value)
	if err != nil || uri.Hostname() == "" || uri.Opaque != "" ||
		(uri.Scheme != "http" && uri.Scheme != "https") || uri.User != nil {
		return url.URL{}, ErrorDescription(ErrorInvalidRequest, "expected an absolute HTTP or HTTPS URL without user information")
	}
	if err := ValidateUTF8Strings(value); err != nil {
		return url.URL{}, err
	}
	if _, err := url.QueryUnescape(uri.RawQuery); err != nil {
		return url.URL{}, ErrorDescription(ErrorInvalidRequest, "invalid URL query component")
	}
	return *uri, nil
}

func ParseEndpointURI(value string) (url.URL, *ProtocolError) {
	uri, err := ParseHTTPURI(value)
	if err != nil {
		return url.URL{}, err
	}
	if uri.Scheme != "https" || strings.Contains(value, "#") {
		return url.URL{}, ErrorDescription(ErrorInvalidRequest, "endpoint URL must use HTTPS and have no fragment")
	}
	return uri, nil
}

func ParseIssuerURI(value string) (url.URL, *ProtocolError) {
	uri, err := ParseEndpointURI(value)
	if err != nil {
		return url.URL{}, err
	}
	if uri.RawQuery != "" || uri.ForceQuery {
		return url.URL{}, ErrorDescription(ErrorInvalidRequest, "issuer URL must not contain a query")
	}
	return uri, nil
}

var ScopePattern = regexp.MustCompile(`^[\x21\x23-\x5B\x5D-\x7E]+$`)

func DecodeScope(raw string) ([]string, *ProtocolError) {
	if raw == "" {
		return nil, nil
	}

	scopes := strings.Split(raw, " ")
	err := ValidateScopes(scopes)
	return scopes, err
}

func ValidateScopes(scopes []string) (err *ProtocolError) {
	err = &ProtocolError{Code: ErrorInvalidScope, Description: "malformed scope"}
	for _, scope := range scopes {
		if scope == "" {
			return err
		}
		if !ScopePattern.MatchString(scope) {
			return err
		}
	}

	return nil
}

func ValidateUTF8Strings(values ...string) (err *ProtocolError) {
	err = ErrorDescription(ErrorInvalidRequest, "values must be UTF-8")
	for _, value := range values {
		if !utf8.ValidString(value) {
			return err
		}
	}
	return nil
}

func ValidateParameters(values url.Values, required ...string) *ProtocolError {
	err := ProtocolError{Code: ErrorInvalidRequest}
	for name, entries := range values {
		if len(entries) > 1 {
			err.Description = "request parameters must not be repeated"
			return &err
		}
		if !utf8.ValidString(name) || (len(entries) == 1 && !utf8.ValidString(entries[0])) {
			err.Description = "request parameters must be UTF-8"
			return &err
		}
	}
	for _, name := range required {
		if values.Get(name) == "" {
			err.Description = "missing " + name
			return &err
		}
	}
	return nil
}
