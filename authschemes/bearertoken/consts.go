package bearertoken

const (
	TokenTypeBearer = "Bearer"

	MethodAuthorizationRequestHeader = "method_auth_request_header"
	MethodFormEncodedBodyParameter   = "method_form_encoded_body_parameter"
	MethodURIQueryParameter          = "method_uri_query_parameter"

	ErrorInvalidRequest    = "invalid_request"
	ErrorInvalidToken      = "invalid_token"
	ErrorInsufficientScope = "insufficient_scope"

	headerAuthorization = "Authorization"
	headerAuthenticate  = "WWW-Authenticate"

	accessTokenParam = "access_token"

	realmParam            = "realm"
	scopeParam            = "scope"
	errorParam            = "error"
	errorDescriptionParam = "error_description"
	errorURIParam         = "error_uri"

	contentTypeHeader = "Content-Type"
	contentTypeForm   = "application/x-www-form-urlencoded"
)
