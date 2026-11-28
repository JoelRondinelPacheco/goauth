package oauth2

import (
	"encoding/json"
	"fmt"
	"net/url"
	"time"
)

type AuthorizationCode interface {
	ClientID() string
	RedirectionURI() url.URL
	Code() string
	ExpiresAt() time.Time
	// TODO: add leeway
	Consumed() bool
	MarkConsumed() error // TODO check how to handle consumed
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

func (ac *authorizationCode) MarkConsumed() (err error) {
	if ac.Consumed() {
		err = fmt.Errorf("token already consumed")
		return
	}
	if !time.Now().Before(ac.ExpiresAt()) {
		err = fmt.Errorf("token expired")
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
	responseType   ResponseType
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
	b.scope = scope
	return b
}

func (b *AuthCodeBuilder) Consumed(consumed bool) *AuthCodeBuilder {
	b.consumed = consumed
	return b
}

// TODO: add builder for "new" auth code? i.e. consumed false
// TODO: return procotlerr?
func (b *AuthCodeBuilder) Build() (AuthorizationCode, error) {
	if b.responseType != ResponseTypeCode || b.clientID == "" || b.code == "" || b.expiresAt.IsZero() {
		return nil, fmt.Errorf("incomplete authorization code")
	}
	if err := ValidateRedirectURI(b.redirectionURI); err != nil {
		return nil, err
	}
	if b.requestURI.String() == "" {
		if err := ValidateRedirectURI(b.requestURI); err != nil {
			return nil, err
		}
		if b.requestURI.String() != b.redirectionURI.String() {
			return nil, fmt.Errorf("request and selected redirect differ")
		}
	}
	code := &authorizationCode{
		clientID:    b.clientID,
		redirectURI: b.redirectionURI,
		requestURI:  b.requestURI,
		subject:     b.subject,
		scope:       b.scope,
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
