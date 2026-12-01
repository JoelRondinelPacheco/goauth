package registration

import (
	"context"

	"goauth/oauth2"

	"goauth/client"
)

func Register(ctx context.Context, request client.Registration) (response client.ClientRegistrationResponse, err *oauth2.ProtocolError) {
	request.ApplyDefaults()
	if err = request.Validate(); err != nil {
		return
	}
	if err = validateRegistration(ctx, &request); err != nil {
		return
	}
	registered, secret, err := generateClient(ctx, request.Metadata)
	if err != nil {
		return
	}
	if err = saveClient(ctx, registered); err != nil {
		return
	}
	response = registered.ToRegistrationResponseDTO(secret)
	// TODO add SoftwareStatement in ToRegistrationResponseDTO
	response.SoftwareStatement = request.SoftwareStatement
	return response, nil
}

// Server specific validations
func validateRegistration(ctx context.Context, request *client.Registration) (err *oauth2.ProtocolError) {
	return
}

func generateClient(ctx context.Context, metadata client.Metadata) (registered client.Registered, secret string, err *oauth2.ProtocolError) {
	// Table ClientPublicIDs
	// - publicID
	// - clientID
	//
	// Table client secret?
	// - id
	// - clientId
	// - clientPublicID
	// - secretHash
	//
	// Table client
	err = oauth2.ErrorDescription(oauth2.ErrorServerError, "client persistence is not implemented")
	return
}

func saveClient(ctx context.Context, registered client.Registered) (err *oauth2.ProtocolError) {
	err = oauth2.ErrorDescription(oauth2.ErrorServerError, "client persistence is not implemented")
	return
}
