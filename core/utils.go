package oauth2

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// https://www.rfc-editor.org/info/rfc6749/#section-3.1.2
func ValidateRedirectURI(url url.URL) error {
	if !url.IsAbs() {
		return errors.New("redirect uri must be absolute")
	}
	if url.Fragment != "" {
		return errors.New("redirect uri must not include fragment")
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

func ParseRedirectURI(value string) (url.URL, error) {
	if strings.Contains(value, "#") {
		return url.URL{}, fmt.Errorf("redirect URI contains fragment")
	}
	u, err := url.Parse(value)
	if err != nil {
		return url.URL{}, err
	}
	if err := ValidateRedirectURI(*u); err != nil {
		return url.URL{}, err
	}
	return *u, nil
}
