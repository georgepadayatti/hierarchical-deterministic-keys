package eudi

import (
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"strings"

	jose "github.com/go-jose/go-jose/v4"
)

type Verifier struct {
	TrustedIssuers map[string]*ecdsa.PublicKey
}

func NewVerifier() *Verifier {
	return &Verifier{
		TrustedIssuers: make(map[string]*ecdsa.PublicKey),
	}
}

func (v *Verifier) AddTrustedIssuer(name string, pub *ecdsa.PublicKey) {
	v.TrustedIssuers[name] = pub
}

// VerifyPresentationWithKeyBinding verifies the JWS credential and the Key Binding JWT.
func (v *Verifier) VerifyPresentationWithKeyBinding(presentation string, expectedNonce, expectedAud string) (map[string]interface{}, error) {
	// 1. Separate JWS and KB-JWT
	parts := strings.Split(presentation, "~")
	if len(parts) != 2 {
		return nil, fmt.Errorf("invalid presentation format, expected JWS~KB-JWT")
	}
	issuerJWS := parts[0]
	kbJWT := parts[1]

	// 2. Verify Issuer Signature
	jwsObject, err := jose.ParseSigned(issuerJWS, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return nil, fmt.Errorf("failed to parse JWS: %v", err)
	}

	// Inspect payload to find issuer
	payloadBytes := jwsObject.UnsafePayloadWithoutVerification()
	var claims map[string]interface{}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, err
	}

	issuerName, ok := claims["iss"].(string)
	if !ok {
		return nil, fmt.Errorf("missing iss claim")
	}

	issuerKey, ok := v.TrustedIssuers[issuerName]
	if !ok {
		return nil, fmt.Errorf("issuer not trusted: %s", issuerName)
	}

	// Verify Signature
	if _, err := jwsObject.Verify(issuerKey); err != nil {
		return nil, fmt.Errorf("issuer signature invalid: %v", err)
	}

	// 3. Verify Key Binding
	// Extract cnf from claims
	cnfMap, ok := claims["cnf"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("missing cnf claim for key binding")
	}

	jwkMap, ok := cnfMap["jwk"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("invalid cnf structure")
	}

	jwkBytes, _ := json.Marshal(jwkMap)
	var jwk JWK
	if err := json.Unmarshal(jwkBytes, &jwk); err != nil {
		return nil, fmt.Errorf("failed to parse JWK: %v", err)
	}

	holderKey := jwk.ToPublicKey()

	// Verify KB-JWT signature
	kbJwsObject, err := jose.ParseSigned(kbJWT, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return nil, fmt.Errorf("failed to parse KB-JWT: %v", err)
	}

	if _, err := kbJwsObject.Verify(holderKey); err != nil {
		return nil, fmt.Errorf("key binding signature invalid: %v", err)
	}

	// Verify KB-JWT Claims (aud, nonce)
	kbPayload := kbJwsObject.UnsafePayloadWithoutVerification()
	var kbClaims map[string]interface{}
	if err := json.Unmarshal(kbPayload, &kbClaims); err != nil {
		return nil, err
	}

	if kbClaims["nonce"] != expectedNonce {
		return nil, fmt.Errorf("nonce mismatch: got %v, want %s", kbClaims["nonce"], expectedNonce)
	}
	if kbClaims["aud"] != expectedAud {
		return nil, fmt.Errorf("aud mismatch: got %v, want %s", kbClaims["aud"], expectedAud)
	}

	return claims, nil
}
