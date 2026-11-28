package oauth2

// TODO: add json?
type ProtocolError struct {
	Code        string
	Description string
	URI         string // TODO: use url.URL?
	State       string
}

func (e *ProtocolError) Error() string { return e.Code }

var _ error = (*ProtocolError)(nil)

func ErrorDescription(code, description string) ProtocolError {
	return ProtocolError{
		Code: code, Description: description,
	}
}
