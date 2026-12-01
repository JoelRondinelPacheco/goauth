package oauth2

import (
	"encoding/json"
	"net/url"
	"slices"
	"time"
)

type AuthorizationCode interface {
	ClientID() string
	RedirectionURI() url.URL
	Code() string
	ExpiresAt() time.Time
	// TODO: add leeway
	Consumed() bool
	MarkConsumed() *ProtocolError // TODO check how to handle consumed
}

type authorizationCode struct {
	clientID    string
	redirectURI url.URL
	code        string
	expiresAt   time.Time
	consumed    bool
	requestURI  url.URL
	subject     string
	scope       []string
}

func (ac *authorizationCode) ClientID() string {
	return ac.clientID
}

func (ac *authorizationCode) RedirectionURI() url.URL {
	return ac.redirectURI
}

func (ac *authorizationCode) Code() string {
	return ac.code
}

func (ac *authorizationCode) ExpiresAt() time.Time {
	return ac.expiresAt
}

func (ac *authorizationCode) Consumed() bool {
	return ac.consumed
}

func (ac *authorizationCode) markConsumed() {
	ac.consumed = true
}

func (ac *authorizationCode) MarkConsumed() (err *ProtocolError) {
	if ac.Consumed() {
		err = ErrorDescription(ErrorInvalidGrant, "authorization code already consumed")
		return
	}
	if !time.Now().Before(ac.ExpiresAt()) {
		err = ErrorDescription(ErrorInvalidGrant, "authorization code expired")
		return
	}
	ac.consumed = true
	return nil
}

// Builder

type AuthCodeBuilder struct {
	clientID       string
	redirectionURI url.URL
	code           string
	expiresAt      time.Time
	consumed       bool
	requestURI     url.URL
	subject        string
	scope          []string
}

func NewAuthCodeBuilder() *AuthCodeBuilder {
	return &AuthCodeBuilder{}
}

func (b *AuthCodeBuilder) ClientID(id string) *AuthCodeBuilder {
	b.clientID = id
	return b
}

func (b *AuthCodeBuilder) RedirectURI(uri url.URL) *AuthCodeBuilder {
	b.redirectionURI = uri
	return b
}

func (b *AuthCodeBuilder) RequestURI(uri url.URL) *AuthCodeBuilder {
	b.requestURI = uri
	return b
}

func (b *AuthCodeBuilder) Code(code string) *AuthCodeBuilder {
	b.code = code
	return b
}

func (b *AuthCodeBuilder) ExpiresAt(time time.Time) *AuthCodeBuilder {
	b.expiresAt = time
	return b
}

func (b *AuthCodeBuilder) Subject(subject string) *AuthCodeBuilder {
	b.subject = subject
	return b
}

func (b *AuthCodeBuilder) Scope(scope []string) *AuthCodeBuilder {
	b.scope = slices.Clone(scope)
	return b
}

func (b *AuthCodeBuilder) Consumed(consumed bool) *AuthCodeBuilder {
	b.consumed = consumed
	return b
}

// TODO: add builder for "new" auth code? i.e. consumed false
func (b *AuthCodeBuilder) Build() (AuthorizationCode, *ProtocolError) {
	if b.clientID == "" || b.code == "" || b.expiresAt.IsZero() {
		return nil, ErrorDescription(ErrorInvalidRequest, "incomplete authorization code")
	}
	if err := ValidateRedirectURI(b.redirectionURI); err != nil {
		return nil, err
	}
	if b.requestURI.String() != "" {
		if err := ValidateRedirectURI(b.requestURI); err != nil {
			return nil, err
		}
		if b.requestURI.String() != b.redirectionURI.String() {
			return nil, ErrorDescription(ErrorInvalidRequest, "request and selected redirect differ")
		}
	}
	if err := ValidateUTF8Strings(b.clientID, b.code, b.subject); err != nil {
		return nil, err
	}
	if err := ValidateScopes(b.scope); err != nil {
		return nil, err
	}
	code := &authorizationCode{
		clientID:    b.clientID,
		redirectURI: b.redirectionURI,
		requestURI:  b.requestURI,
		subject:     b.subject,
		scope:       slices.Clone(b.scope),
		code:        b.code,
		expiresAt:   b.expiresAt,
		consumed:    b.consumed,
	}
	return code, nil
}

func AuthCodeToJSONResponse(ac AuthorizationCode, state string) ([]byte, error) {
	res := AuthorizationCodeResponse{
		Code:  ac.Code(),
		State: state,
	}
	return json.Marshal(res)
}

type AuthorizationCodeResponse struct {
	Code  string `json:"code"`
	State string `json:"state,omitempty"`
}
