package registration

import (
	"encoding/json"
	"net/http"
	"net/url"

	"goauth/auth"
	"goauth/client"
)

type Endpoint struct{}

var _ auth.RegistrationEndpoint = (*Endpoint)(nil)

func (e *Endpoint) URL() url.URL {
	return url.URL{Scheme: "https", Host: "auth.example.com", Path: "/register"}
}

func (e *Endpoint) Handler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		return
	}
	request, err := client.NewRegistration(r.Body)
	if err != nil {
		return
	}
	response, err := Register(r.Context(), request)
	if err != nil {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	if err := json.NewEncoder(w).Encode(response); err != nil {
		return
	}
}
