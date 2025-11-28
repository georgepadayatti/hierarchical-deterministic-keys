package eudi

import (
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"
	"time"

	hkdfcrypto "github.com/georgepadayatti/hkdf/pkg/crypto"
	jose "github.com/go-jose/go-jose/v4"
)

type Holder struct {
	device  *hkdfcrypto.Device
	seed    []byte
	rootHDK *hkdfcrypto.HDK
}

func NewHolder(device *hkdfcrypto.Device) (*Holder, error) {
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}

	rootHDK, err := hkdfcrypto.DeriveRootHDK(device.PublicKey, seed)
	if err != nil {
		return nil, err
	}

	return &Holder{
		device:  device,
		seed:    seed,
		rootHDK: rootHDK,
	}, nil
}

func (h *Holder) DeriveKeyForIssuer(index uint32) (JWK, *big.Int, error) {
	childHDK, err := hkdfcrypto.DeriveChildHDK(h.rootHDK, index)
	if err != nil {
		return JWK{}, nil, err
	}

	totalBlind := childHDK.BlindingFactor
	jwk := PublicKeyToJWK(childHDK.PublicKey)
	return jwk, totalBlind, nil
}

func (h *Holder) DevicePublicKey() *ecdsa.PublicKey {
	return h.device.PublicKey
}

// CreatePresentationWithKeyBinding takes the issued JWS and adds a Key Binding JWT using the derived key.
// Returns format: JWS~KB-JWT
func (h *Holder) CreatePresentationWithKeyBinding(issuedJWS string, index uint32, aud, nonce string) (string, error) {
	// 1. Re-derive the key to sign
	childHDK, err := hkdfcrypto.DeriveChildHDK(h.rootHDK, index)
	if err != nil {
		return "", err
	}

	privKey := hkdfcrypto.ReconstructPrivateKey(h.device.PrivateKey, childHDK)

	// 2. Create Key Binding JWT
	// Claims: aud, nonce, iat, sd_hash (hash of the issued JWS to bind them)
	// For simplicity, we just sign over aud/nonce.
	// In strict SD-JWT, KB-JWT includes sd_hash. Here we are just binding the key possession.

	kbClaims := map[string]interface{}{
		"aud":   aud,
		"nonce": nonce,
		"iat":   time.Now().Unix(),
	}

	// Sign KB-JWT
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: privKey},
		&jose.SignerOptions{ExtraHeaders: map[jose.HeaderKey]interface{}{"typ": "kb+jwt"}})
	if err != nil {
		return "", fmt.Errorf("failed to create KB signer: %v", err)
	}

	payloadBytes, err := json.Marshal(kbClaims)
	if err != nil {
		return "", err
	}

	kbJwsObject, err := signer.Sign(payloadBytes)
	if err != nil {
		return "", fmt.Errorf("failed to sign KB-JWT: %v", err)
	}

	kbJwtString, err := kbJwsObject.CompactSerialize()
	if err != nil {
		return "", fmt.Errorf("failed to serialize KB-JWT: %v", err)
	}

	// 3. Combine: JWS~KB-JWT
	return fmt.Sprintf("%s~%s", issuedJWS, kbJwtString), nil
}
