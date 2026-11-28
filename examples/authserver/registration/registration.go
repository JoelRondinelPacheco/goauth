package registration

import (
	"context"

	"goauth/client"
)

func Register(ctx context.Context, request client.Registration) (response client.ClientRegistrationResponse, err error) {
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
func validateRegistration(ctx context.Context, request *client.Registration) (err error) {
	return
}

func generateClient(ctx context.Context, metadata client.Metadata) (registered client.Registered, secret string, err error) {
	return
}

func saveClient(ctx context.Context, registered client.Registered) (err error) {
	return
}
