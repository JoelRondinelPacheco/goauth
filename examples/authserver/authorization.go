package authserver

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"goauth/auth"
	"goauth/oauth2"
)

func AuthorizationEndpointHandler(endpoint *auth.AuthorizationEndpoint) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Auth server MUST verify identity of the resource owner
		var err error
		var responseType string
		var request oauth2.AuthRequest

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
		if request, err = auth.DecodeAuthorizationRequest(r); err != nil {
			return
		}
		handler, ok := endpoint.ResponseTypes[oauth2.ResponseType(responseType)]
		if !ok {
			return
		}
		response, err := handler.HandleAuthorizationType(request)
		if err != nil {
			return
		}
		response.RedirectionURI()
		// TODO redirect to redirection uri
	}
}

// Response type handlers supported by the server
type AuthorizationCodeGrantAuthRequest struct{}

func (h *AuthorizationCodeGrantAuthRequest) HandleAuthorizationType(request oauth2.AuthRequest) (res oauth2.AuthorizationResponse, err error) {
	// TODO Handle auth code permision
	return
}

type ImplicitGrantAuthRequest struct{}

func (h *ImplicitGrantAuthRequest) HandleAuthorizationType(request oauth2.AuthRequest) (res oauth2.AuthorizationResponse, err error) {
	// TODO Handle token code permision
	return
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
