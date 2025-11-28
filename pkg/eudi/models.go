package eudi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"math/big"
)

// JWK represents a JSON Web Key (subset for EC P-256).
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// ToPublicKey converts a JWK to an ecdsa.PublicKey.
func (j *JWK) ToPublicKey() *ecdsa.PublicKey {
	// Simplified for demo: assumes P-256
	xBytes, _ := base64.RawURLEncoding.DecodeString(j.X)
	yBytes, _ := base64.RawURLEncoding.DecodeString(j.Y)

	return &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(xBytes),
		Y:     new(big.Int).SetBytes(yBytes),
	}
}

// JWS represents a JSON Web Signature.
// For this demo, we just store the raw parts or the compact string.
// We'll store the compact serialization.
type JWS string

// Credential represents the payload of a VC.
type Credential struct {
	Subject string `json:"sub"`
	Issuer  string `json:"iss"`
	// The public key of the holder (bound to this credential)
	CNF struct {
		JWK JWK `json:"jwk"`
	} `json:"cnf"`
	Claims map[string]interface{} `json:"claims"`
}

// PublicKeyToJWK converts an ecdsa.PublicKey to a JWK.
func PublicKeyToJWK(pub *ecdsa.PublicKey) JWK {
	return JWK{
		Kty: "EC",
		Crv: "P-256",
		X:   base64.RawURLEncoding.EncodeToString(pub.X.Bytes()),
		Y:   base64.RawURLEncoding.EncodeToString(pub.Y.Bytes()),
	}
}
