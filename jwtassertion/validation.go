package jwtassertion

import (
	"slices"
	"time"

	"goauth/oauth2"
)

func ValidateGrant(request GrantRequest, ctx ValidationCtx) (JWTClaims, *oauth2.ProtocolError) {
	if request == nil || request.GrantType() != oauth2.GrantTypeJWTBearer || request.Assertion() == "" {
		return nil, protocolError(oauth2.ErrorInvalidRequest, "invalid JWT bearer grant request")
	}
	return validate(request.Assertion(), ctx, oauth2.ErrorInvalidGrant)
}

func ValidateClientAuthentication(request ClientAuthentication, ctx ClientValidationCtx) (JWTClaims, *oauth2.ProtocolError) {
	if request == nil || request.ClientAssertionType() != oauth2.ClientAssertionTypeJWTBearer || request.ClientAssertion() == "" {
		return nil, protocolError(oauth2.ErrorInvalidClient, "invalid JWT client authentication")
	}
	if ctx.ClientID == "" {
		return nil, protocolError(oauth2.ErrorServerError, "missing registered client_id")
	}
	claims, err := validate(request.ClientAssertion(), ctx.ValidationCtx, oauth2.ErrorInvalidClient)
	if err != nil {
		return nil, err
	}
	if claims.Subject() != ctx.ClientID || (request.ClientID() != "" && request.ClientID() != ctx.ClientID) {
		return nil, protocolError(oauth2.ErrorInvalidClient, "subject and client_id must identify the registered client")
	}
	return claims, nil
}

func validate(assertion string, ctx ValidationCtx, code string) (JWTClaims, *oauth2.ProtocolError) {
	if ctx.Verify == nil || ctx.Issuer == "" || ctx.Audience == "" || len(ctx.AllowedAlgorithms) == 0 {
		return nil, protocolError(oauth2.ErrorServerError, "missing JWT assertion validation configuration")
	}
	if ctx.Leeway < 0 || ctx.MaxRemainingLifetime < 0 || ctx.MaxAge < 0 {
		return nil, protocolError(oauth2.ErrorServerError, "JWT assertion time limits must not be negative")
	}
	for _, algorithm := range ctx.AllowedAlgorithms {
		if algorithm == "" || algorithm == "none" {
			return nil, protocolError(oauth2.ErrorServerError, "JWT assertions require signed algorithms")
		}
	}
	claims, header, err := ctx.Verify(assertion, slices.Clone(ctx.AllowedAlgorithms))
	if err != nil || claims == nil || header == nil {
		return nil, protocolError(code, "JWT assertion verification failed")
	}
	if header.Algoritm() == "" || header.Algoritm() == "none" || !slices.Contains(ctx.AllowedAlgorithms, header.Algoritm()) {
		return nil, protocolError(code, "unsupported JWT assertion algorithm")
	}
	if claims.Issuer() != ctx.Issuer {
		return nil, protocolError(code, "invalid issuer")
	}
	if claims.Subject() == "" {
		return nil, protocolError(code, "missing subject")
	}
	if !slices.Contains(claims.Audience(), ctx.Audience) {
		return nil, protocolError(code, "invalid audience")
	}
	now := time.Now()
	if ctx.Now != nil {
		now = ctx.Now()
	}
	expiresAt := claims.ExpiresAt()
	if expiresAt.IsZero() || !now.Add(-ctx.Leeway).Before(expiresAt) {
		return nil, protocolError(code, "missing expiration or expired assertion")
	}
	if notBefore := claims.NotBefore(); !notBefore.IsZero() && now.Add(ctx.Leeway).Before(notBefore) {
		return nil, protocolError(code, "assertion is not yet valid")
	}
	if ctx.MaxRemainingLifetime > 0 && expiresAt.After(now.Add(ctx.MaxRemainingLifetime).Add(ctx.Leeway)) {
		return nil, protocolError(code, "assertion expiration is too far in the future")
	}
	if issuedAt := claims.IssuedAt(); !issuedAt.IsZero() {
		if issuedAt.After(now.Add(ctx.Leeway)) {
			return nil, protocolError(code, "assertion issued in the future")
		}
		if ctx.MaxAge > 0 && issuedAt.Before(now.Add(-ctx.MaxAge).Add(-ctx.Leeway)) {
			return nil, protocolError(code, "assertion is too old")
		}
	} else if ctx.MaxAge > 0 {
		return nil, protocolError(code, "issued_at is required when maximum age is configured")
	}
	return claims, nil
}
