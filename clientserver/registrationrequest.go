package clientserver

import (
	"encoding/json"
	"io"
	"net/url"
	"slices"

	"goauth/client"
	"goauth/oauth2"
)

// TODO: move to package?
type ClientRegistrationRequest interface {
	RedirectURIs() []url.URL
	TokenEndpointAuthMethod() string
	GrantTypes() []string
	ResponseTypes() []string

	Name() string
	ClientURI() url.URL
	LogoURI() url.URL
	Scope() string
	Contacts() []string
	TosURI() url.URL
	PolicyURI() url.URL

	JwksURI() url.URL
	Jwks() json.RawMessage
	SoftwareID() string
	SoftwareVersion() string
}
type clientRegistrationRequest struct {
	redirectURIs            []url.URL
	tokenEndpointAuthMethod string
	grantTypes              []string
	responseTypes           []string

	name      string
	clientURI url.URL
	logoURI   url.URL
	scope     string
	contacts  []string
	tosURI    url.URL
	policyURI url.URL

	jwksURI         url.URL
	jwks            json.RawMessage
	softwareID      string
	softwareVersion string
}

var _ ClientRegistrationRequest = (*clientRegistrationRequest)(nil)

func (r *clientRegistrationRequest) RedirectURIs() []url.URL {
	return cloneURIs(r.redirectURIs)
}

func (r *clientRegistrationRequest) TokenEndpointAuthMethod() string {
	return r.tokenEndpointAuthMethod
}

func (r *clientRegistrationRequest) GrantTypes() []string {
	return slices.Clone(r.grantTypes)
}

func (r *clientRegistrationRequest) ResponseTypes() []string {
	return slices.Clone(r.responseTypes)
}

func (r *clientRegistrationRequest) Name() string {
	return r.name
}

func (r *clientRegistrationRequest) ClientURI() url.URL {
	return r.clientURI
}

func (r *clientRegistrationRequest) LogoURI() url.URL {
	return r.logoURI
}

func (r *clientRegistrationRequest) Scope() string {
	return r.scope
}

func (r *clientRegistrationRequest) Contacts() []string {
	return slices.Clone(r.contacts)
}

func (r *clientRegistrationRequest) TosURI() url.URL {
	return r.tosURI
}

func (r *clientRegistrationRequest) PolicyURI() url.URL {
	return r.policyURI
}

func (r *clientRegistrationRequest) JwksURI() url.URL {
	return r.jwksURI
}

func (r *clientRegistrationRequest) Jwks() json.RawMessage {
	return slices.Clone(r.jwks)
}

func (r *clientRegistrationRequest) SoftwareID() string {
	return r.softwareID
}

func (r *clientRegistrationRequest) SoftwareVersion() string {
	return r.softwareVersion
}

func cloneURIs(uris []url.URL) []url.URL {
	return slices.Clone(uris)
}

type ClientRegistrationRequestBuilder struct {
	request clientRegistrationRequest
}

func NewClientRegistrationRequestBuilder() *ClientRegistrationRequestBuilder {
	return &ClientRegistrationRequestBuilder{}
}

func (b *ClientRegistrationRequestBuilder) RedirectURIs(uris []url.URL) *ClientRegistrationRequestBuilder {
	b.request.redirectURIs = cloneURIs(uris)
	return b
}

func (b *ClientRegistrationRequestBuilder) TokenEndpointAuthMethod(method string) *ClientRegistrationRequestBuilder {
	b.request.tokenEndpointAuthMethod = method
	return b
}

func (b *ClientRegistrationRequestBuilder) GrantTypes(grantTypes []string) *ClientRegistrationRequestBuilder {
	b.request.grantTypes = slices.Clone(grantTypes)
	return b
}

func (b *ClientRegistrationRequestBuilder) ResponseTypes(responseTypes []string) *ClientRegistrationRequestBuilder {
	b.request.responseTypes = slices.Clone(responseTypes)
	return b
}

func (b *ClientRegistrationRequestBuilder) Name(name string) *ClientRegistrationRequestBuilder {
	b.request.name = name
	return b
}

func (b *ClientRegistrationRequestBuilder) ClientURI(uri url.URL) *ClientRegistrationRequestBuilder {
	b.request.clientURI = uri
	return b
}

func (b *ClientRegistrationRequestBuilder) LogoURI(uri url.URL) *ClientRegistrationRequestBuilder {
	b.request.logoURI = uri
	return b
}

func (b *ClientRegistrationRequestBuilder) Scope(scope string) *ClientRegistrationRequestBuilder {
	b.request.scope = scope
	return b
}

func (b *ClientRegistrationRequestBuilder) Contacts(contacts []string) *ClientRegistrationRequestBuilder {
	b.request.contacts = slices.Clone(contacts)
	return b
}

func (b *ClientRegistrationRequestBuilder) TosURI(uri url.URL) *ClientRegistrationRequestBuilder {
	b.request.tosURI = uri
	return b
}

func (b *ClientRegistrationRequestBuilder) PolicyURI(uri url.URL) *ClientRegistrationRequestBuilder {
	b.request.policyURI = uri
	return b
}

func (b *ClientRegistrationRequestBuilder) JwksURI(uri url.URL) *ClientRegistrationRequestBuilder {
	b.request.jwksURI = uri
	return b
}

func (b *ClientRegistrationRequestBuilder) Jwks(jwks json.RawMessage) *ClientRegistrationRequestBuilder {
	b.request.jwks = slices.Clone(jwks)
	return b
}

func (b *ClientRegistrationRequestBuilder) SoftwareID(id string) *ClientRegistrationRequestBuilder {
	b.request.softwareID = id
	return b
}

func (b *ClientRegistrationRequestBuilder) SoftwareVersion(version string) *ClientRegistrationRequestBuilder {
	b.request.softwareVersion = version
	return b
}

func (b *ClientRegistrationRequestBuilder) Build() (ClientRegistrationRequest, *oauth2.ProtocolError) {
	registration := client.Registration{Metadata: client.Metadata{
		RedirectURIs:            b.request.redirectURIs,
		TokenEndpointAuthMethod: b.request.tokenEndpointAuthMethod,
		GrantTypes:              b.request.grantTypes,
		ResponseTypes:           b.request.responseTypes,
		ClientURI:               b.request.clientURI,
		LogoURI:                 b.request.logoURI,
		TosURI:                  b.request.tosURI,
		PolicyURI:               b.request.policyURI,
		JwksURI:                 b.request.jwksURI,
		Jwks:                    b.request.jwks,
		Scope:                   b.request.scope,
	}}
	registration.ApplyDefaults()
	if err := registration.Validate(); err != nil {
		return nil, err
	}
	request := b.request
	request.redirectURIs = cloneURIs(request.redirectURIs)
	request.grantTypes = slices.Clone(request.grantTypes)
	request.responseTypes = slices.Clone(request.responseTypes)
	request.contacts = slices.Clone(request.contacts)
	request.jwks = slices.Clone(request.jwks)
	return &request, nil
}

func EncodeClientRegistrationRequest(
	writer io.Writer,
	request ClientRegistrationRequest,
) error {
	raw := client.ClientRegistrationRequest{
		ClientMetadata: client.ClientMetadata{
			RedirectURIs:            encodeURIs(request.RedirectURIs()),
			TokenEndpointAuthMethod: request.TokenEndpointAuthMethod(),
			GrantTypes:              request.GrantTypes(),
			ResponseTypes:           request.ResponseTypes(),
			Name:                    request.Name(),
			ClientURI:               encodeURI(request.ClientURI()),
			LogoURI:                 encodeURI(request.LogoURI()),
			Scope:                   request.Scope(),
			Contacts:                request.Contacts(),
			TosURI:                  encodeURI(request.TosURI()),
			PolicyURI:               encodeURI(request.PolicyURI()),
			JwksURI:                 encodeURI(request.JwksURI()),
			Jwks:                    request.Jwks(),
			SoftwareID:              request.SoftwareID(),
			SoftwareVersion:         request.SoftwareVersion(),
		},
	}

	return json.NewEncoder(writer).Encode(raw)
}

func encodeURI(uri url.URL) string {
	return uri.String()
}

func encodeURIs(uris []url.URL) []string {
	if uris == nil {
		return nil
	}

	result := make([]string, len(uris))

	for i, uri := range uris {
		result[i] = uri.String()
	}

	return result
}
