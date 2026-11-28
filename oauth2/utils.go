package oauth2

import (
	"fmt"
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
func ValidateRedirectURI(uri url.URL) (err *ProtocolError) {
	err.Code = ErrorInvalidRequest
	if !uri.IsAbs() {
		err.Description = "redirect URI must be absolute"
		return
	}

	if uri.Fragment != "" || uri.RawFragment != "" {
		err.Description = "redirect URI must not contain a fragment component"
		return
	}

	if _, parseErr := url.ParseQuery(uri.RawQuery); err != nil {
		err.Description = fmt.Errorf("invalid redirect URI query component: %w", parseErr).Error()
		return
	}

	return nil
}

func SingleValues(values url.Values, names ...string) error {
	for _, name := range names {
		if len(values[name]) > 1 {
			return fmt.Errorf("duplicate parameter %s", name)
		}
	}
	return nil
}

func SingleValuesMap(values map[string][]string, names ...string) error {
	for _, name := range names {
		if len(values[name]) > 1 {
			return fmt.Errorf("duplicate parameter %s", name)
		}
	}
	return nil
}

func ParseRedirectURI(value string) (url.URL, error) {
	u, err := url.Parse(value)
	if err != nil {
		return url.URL{}, err
	}
	if err := ValidateRedirectURI(*u); err != nil {
		return url.URL{}, err
	}
	return *u, nil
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
	err.Code = ErrorInvalidRequest
	err.Description = "values must be UTF-8"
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
