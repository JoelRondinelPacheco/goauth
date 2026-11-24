package oauth2

import "net/http"

type ProtocolError struct {
	Code        string `json:"error"`
	Description string `json:"error_description,omitempty"`
	Status      int    `json:"-"`
}

func (e *ProtocolError) Error() string { return e.Code }
func ProtocolErrorCode(code string) *ProtocolError {
	return &ProtocolError{Code: code, Status: http.StatusBadRequest}
}
