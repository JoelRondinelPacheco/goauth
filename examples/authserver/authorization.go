package authserver

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

func AuthorizationEndpoint(w http.ResponseWriter, r *http.Request) {
	// Auth server MUST verify identity of the resource owner
	var err error
	var responseType string
	if err = r.ParseForm(); err != nil {
		http.Error(w, "invalid_request", http.StatusBadRequest)
		return
	}
	params := r.Form
	if err = ValidateNoDuplicateParams(params); err != nil {
		return
	}
	if responseType, err = RequireResponseType(params); err != nil {
		return
	}

	// Here, depending on response type, call the handler
}

// TODO move to core?
func RequireResponseType(params url.Values) (string, error) {
	responseType := params.Get("response_type")
	if responseType == "" {
		return "", errors.New("missing response_type")
	}

	return responseType, nil
}

// TODO move to core?
func ValidateNoDuplicateParams(params url.Values) error {
	for name, values := range params {
		if len(values) > 1 {
			return fmt.Errorf("repeated parameter: %s", name)
		}
	}

	return nil
}
