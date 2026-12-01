package oauth2

type ProtocolError struct {
	Code        string `json:"error"`
	Description string `json:"error_description,omitempty"`
	URI         string `json:"error_uri,omitempty"`
	State       string `json:"state,omitempty"`
}

func (e *ProtocolError) Error() string { return e.Code }

var _ error = (*ProtocolError)(nil)

func ErrorDescription(code, description string) *ProtocolError {
	return &ProtocolError{
		Code: code, Description: description,
	}
}
