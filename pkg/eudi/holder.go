package eudi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"
	"time"

	hkdfcrypto "github.com/georgepadayatti/hierarchical-deterministic-keys/pkg/crypto"
	jose "github.com/go-jose/go-jose/v4"
)

type Holder struct {
	device  *hkdfcrypto.Device
	seed    []byte
	rootHDK *hkdfcrypto.HDK

	// Remote HDK State
	kemPriv *ecdsa.PrivateKey
	kemPub  *ecdsa.PublicKey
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

	// Generate KEM Key Pair for Remote Derivation
	kemPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	return &Holder{
		device:  device,
		seed:    seed,
		rootHDK: rootHDK,
		kemPriv: kemPriv,
		kemPub:  &kemPriv.PublicKey,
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

// --- Remote HDK Methods ---

// GetKEMPublicKey returns the holder's KEM Public Key to be sent to the Issuer.
func (h *Holder) GetKEMPublicKey() *ecdsa.PublicKey {
	return h.kemPub
}

// DecapSalt processes the Issuer's Key Handle (Ciphertext) to recover the shared Salt.
func (h *Holder) DecapSalt(keyHandle []byte) ([]byte, error) {
	return hkdfcrypto.DHKEM_Decap(h.kemPriv, keyHandle)
}

// DeriveRemoteKey derives the full private key for a remotely generated public key.
// Issuer provides the Public Key, Holder uses the Salt (decapped from handle) to find the private key.
func (h *Holder) DeriveRemoteKey(remoteSalt []byte, index uint32) (*hkdfcrypto.HDK, error) {
	// Holder does the same derivation as Issuer to get the blinding factor
	// BUT Holder needs to start from Parent (Root) to get the full chain?
	// Actually, Remote HDK usually implies the Issuer derived from a Parent Public Key.
	// So Holder derives from Parent Private Key (or Device Key + Root Blind).

	// Spec:
	// Issuer: HDK(index, pk, salt_kem) -> (pk', salt', bf')
	// Holder: Decap -> salt_kem
	// Holder: HDK(index, pk, salt_kem) -> (pk', salt', bf')
	// Holder: BlindPrivateKey(sk, bf') -> sk'

	// Holder uses Device Public Key as the "Parent" for this demo level.
	childHDK, err := hkdfcrypto.DeriveRemoteChildHDK(h.device.PublicKey, remoteSalt, index)
	if err != nil {
		return nil, err
	}

	// Note: childHDK from DeriveRemoteChildHDK only has the blinding factor for THIS step.
	// If we are at Level 1 (Root -> Child), we need to combine with Root Blind?
	// In this demo, `h.rootHDK` is Level 0.
	// If Issuer derives from `devicePub`, then `bf'` is relative to `devicePub`.
	// But Holder's Root HDK already has a blind `sk_root`.
	// If Issuer uses `devicePub` directly, we don't use `h.rootHDK`.
	// We use `devicePub` + `remoteSalt`.
	// So `childHDK.BlindingFactor` is relative to `devicePub`.
	// ReconstructPrivateKey will add it to `devicePriv.D`.
	// This is correct if Issuer used `devicePub` as parent.

	return childHDK, nil
}

// CreatePresentationForRemoteCredential creates a presentation for a credential issued via Remote HDK.
func (h *Holder) CreatePresentationForRemoteCredential(issuedJWS string, remoteSalt []byte, index uint32, aud, nonce string) (string, error) {
	// 1. Re-derive the key to sign
	// Using the Remote Salt (from KEM)
	childHDK, err := h.DeriveRemoteKey(remoteSalt, index)
	if err != nil {
		return "", err
	}

	// Reconstruct Private Key
	// This assumes the "Parent" was the Device Key (Level 0 derivation)
	privKey := hkdfcrypto.ReconstructPrivateKey(h.device.PrivateKey, childHDK)

	// 2. Create Key Binding JWT
	kbClaims := map[string]interface{}{
		"aud":   aud,
		"nonce": nonce,
		"iat":   time.Now().Unix(),
	}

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
