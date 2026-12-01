package oauth2

type (
	ClientType                  string
	ResponseType                string
	GrantType                   string
	ResponseMode                string
	TokenEndpointAuthMethod     string
	ClientRegistrationErrorCode string
)

const (
	ClientTypePublic       ClientType = "public"
	ClientTypeConfidential ClientType = "confidential"
)

const (
	ResponseTypeCode  ResponseType = "code"
	ResponseTypeToken ResponseType = "token"
)

const (
	GrantTypeAuthorizationCode = "authorization_code"
	GrantTypeImplicit          = "implicit"
	GrantTypePassword          = "password"
	GrantTypeClientCredentials = "client_credentials"
	GrantTypeRefreshToken      = "refresh_token"
	GrantTypeJWTBearer         = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	GrantTypeSAML2Bearer       = "urn:ietf:params:oauth:grant-type:saml2-bearer"
)

const (
	ResponseModeQuery    ResponseMode = "query"
	ResponseModeFragment ResponseMode = "fragment"
	ResponseModeFormPost ResponseMode = "form_post"
)

// TODO: check values
const (
	TokenEndpointAuthMethodNone              TokenEndpointAuthMethod = "none"
	TokenEndpointAuthMethodClientSecretPost  TokenEndpointAuthMethod = "client_secret_post"
	TokenEndpointAuthMethodClientSecretBasic TokenEndpointAuthMethod = "client_secret_basic"
)

const (
	InvalidRedirectURI          ClientRegistrationErrorCode = "invalid_redirect_uri"
	InvalidClientMetadata       ClientRegistrationErrorCode = "invalid_client_metadata"
	InvalidSoftwareStatement    ClientRegistrationErrorCode = "invalid_software_statement"
	UnapprovedSoftwareStatement ClientRegistrationErrorCode = "unapproved_software_statement"
)

const ClientAssertionTypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

const (
	ErrorInvalidRequest          = "invalid_request"
	ErrorInvalidClient           = "invalid_client"
	ErrorInvalidGrant            = "invalid_grant"
	ErrorUnauthorizedClient      = "unauthorized_client"
	ErrorAccessDenied            = "access_denied"
	ErrorUnsupportedResponseType = "unsupported_response_type"
	ErrorUnsupportedGrantType    = "unsupported_grant_type"
	ErrorInvalidScope            = "invalid_scope"
	ErrorServerError             = "server_error"
	ErrorTemporarilyUnavailable  = "temporarily_unavailable"
)

// Parsers

func ParseResponseType(value string) (ResponseType, *ProtocolError) {
	responseType := ResponseType(value)

	switch responseType {
	case ResponseTypeCode, ResponseTypeToken:
		return responseType, nil
	default:
		return "", ErrorDescription(ErrorUnsupportedResponseType, "unsupported response_type")
	}
}

func ParseGrantType(value string) (GrantType, *ProtocolError) {
	grantType := GrantType(value)

	switch grantType {
	case GrantTypeAuthorizationCode,
		GrantTypeImplicit,
		GrantTypePassword,
		GrantTypeClientCredentials,
		GrantTypeRefreshToken,
		GrantTypeJWTBearer,
		GrantTypeSAML2Bearer:
		return grantType, nil
	default:
		return "", ErrorDescription(ErrorUnsupportedGrantType, "unsupported grant_type")
	}
}
