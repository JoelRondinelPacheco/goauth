package bearertoken

import (
	"net/http"
	"strings"
)

type WWWAuthenticate interface {
	Status() int
	Realm() string
	Error() string
	ErrorDescription() string
	ErrorURI() string
	Scope() string

	SetScope(scope string)
	SetRealm(realm string)
	SetErrorDescription(description string)
	String() string
}
type wwwAuthenticate struct {
	status           int
	realm            string
	error            string
	errorDescription string
	errorURI         string
	scope            string
}

func (r wwwAuthenticate) Status() int {
	return r.status
}

func (r wwwAuthenticate) Realm() string {
	return r.realm
}

func (r wwwAuthenticate) Error() string {
	return r.error
}

func (r wwwAuthenticate) ErrorDescription() string {
	return r.errorDescription
}

func (r wwwAuthenticate) ErrorURI() string {
	return r.errorURI
}

func (r wwwAuthenticate) Scope() string {
	return r.scope
}

func (r *wwwAuthenticate) SetRealm(realm string) {
	r.realm = realm
}

func (r *wwwAuthenticate) SetScope(scope string) {
	r.scope = scope
}

func (r *wwwAuthenticate) SetErrorDescription(description string) {
	r.errorDescription = description
}

func (r wwwAuthenticate) String() string {
	var b strings.Builder

	b.WriteString("Bearer")

	writeParam(&b, "realm", r.realm)
	writeParam(&b, "error", string(r.error))
	writeParam(&b, "error_description", r.errorDescription)
	writeParam(&b, "scope", r.scope)
	writeParam(&b, "error_uri", r.errorURI)

	return b.String()
}

func writeParam(b *strings.Builder, name, value string) {
	if value == "" {
		return
	}

	if b.Len() == len("Bearer") {
		b.WriteString(" ")
	} else {
		b.WriteString(", ")
	}

	b.WriteString(name)
	b.WriteString(`="`)
	b.WriteString(escapeAuthParam(value))
	b.WriteString(`"`)
}

func escapeAuthParam(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}

func WriteInvalidRequestResponse(w http.ResponseWriter, res WWWAuthenticate) {
	w.Header().Set(headerAuthenticate, res.String())
	w.WriteHeader(res.Status())
}

func invalidRequestRes() WWWAuthenticate {
	return &wwwAuthenticate{
		status: http.StatusUnauthorized,
	}
}

func WWWAuthenticateInvalidToken() WWWAuthenticate {
	return &wwwAuthenticate{
		status: http.StatusUnauthorized,
		error:  ErrorInvalidToken,
	}
}

func WWWAuthenticateInsufficientScope() WWWAuthenticate {
	return &wwwAuthenticate{
		status: http.StatusForbidden,
		error:  ErrorInsufficientScope,
	}
}

func malformedRequest() WWWAuthenticate {
	return &wwwAuthenticate{status: http.StatusBadRequest, error: ErrorInvalidRequest}
}
