package authserver

import (
	"encoding/json"
	"net/http"
	"net/url"
	"time"

	"goauth/auth"
	"goauth/oauth2"
)

type ClientRegistration struct {
	url url.URL
}

var _ auth.RegistrationEndpoint = (*ClientRegistration)(nil)

func (cr *ClientRegistration) URL() url.URL {
	return url.URL{}
}

func (cr *ClientRegistration) Handler(w http.ResponseWriter, r *http.Request) {
	var err error
	var registration auth.ClientRegistration

	if registration, err = auth.NewClientRegistration(r.Body); err != nil {
		return
	}

	registration.ApplyDefaults()

	if err = registration.Validate(); err != nil {
		return
	}

	clientSecret := "todo-gen-client-secret"

	registeredClient := auth.RegisteredClient{
		ClientID:         "example-client-id",
		ClientIDIssuedAt: time.Now().UTC(),
		Metadata:         registration.ClientMetadata,
	}

	if registration.TokenEndpointAuthMethod == string(oauth2.TokenEndpointAuthMethodClientSecretBasic) ||
		registration.TokenEndpointAuthMethod == string(oauth2.TokenEndpointAuthMethodClientSecretPost) {
		clientSecret = "example-client-secret"
	}

	response := registeredClient.ToClientRegistrationResponseDTO(clientSecret)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusCreated)

	if err = json.NewEncoder(w).Encode(response); err != nil {
		return
	}
}
