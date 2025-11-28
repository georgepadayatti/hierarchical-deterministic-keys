package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
)

// Device simulates the Wallet Secure Cryptographic Device (WSCD).
// In a real scenario, PrivateKey never leaves the hardware.
// Ref: Page 13
type Device struct {
	PrivateKey *ecdsa.PrivateKey
	PublicKey  *ecdsa.PublicKey
}

// NewDevice creates a simulated secure device with a P-256 key.
func NewDevice() (*Device, error) {
	curve := elliptic.P256()
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Device{
		PrivateKey: priv,
		PublicKey:  &priv.PublicKey,
	}, nil
}
