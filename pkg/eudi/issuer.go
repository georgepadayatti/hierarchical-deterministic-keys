package eudi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"

	jose "github.com/go-jose/go-jose/v4"
)

type Issuer struct {
	Name       string
	PrivateKey *ecdsa.PrivateKey
}

func NewIssuer(name string) (*Issuer, error) {
	// Issuer needs its own key to sign credentials
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Issuer{
		Name:       name,
		PrivateKey: priv,
	}, nil
}

// IssueCredential verifies the HDK binding and issues a JWS credential with cnf claim.
func (i *Issuer) IssueCredential(devicePub *ecdsa.PublicKey, derivedJWK JWK, blindingFactor *big.Int, claims map[string]interface{}) (string, error) {
	curve := devicePub.Curve

	// 1. Verify Binding (Proof of Association)
	// derivedPK = devicePK + (blindingFactor * G)
	bx, by := curve.ScalarBaseMult(blindingFactor.Bytes())
	expectedX, expectedY := curve.Add(devicePub.X, devicePub.Y, bx, by)

	derivedPub := derivedJWK.ToPublicKey()
	derivedPub.Curve = curve

	if expectedX.Cmp(derivedPub.X) != 0 || expectedY.Cmp(derivedPub.Y) != 0 {
		return "", fmt.Errorf("proof of association failed: derived key is not bound to device key")
	}

	fmt.Printf("[%s] Proof of Association Verified.\n", i.Name)

	// 2. Construct JWT Claims
	jwtClaims := make(map[string]interface{})
	for k, v := range claims {
		jwtClaims[k] = v
	}
	jwtClaims["iss"] = i.Name
	jwtClaims["sub"] = "did:example:holder"

	// Add CNF key for binding
	jwtClaims["cnf"] = map[string]interface{}{
		"jwk": derivedJWK,
	}

	// 3. Sign (JWS)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: i.PrivateKey},
		&jose.SignerOptions{ExtraHeaders: map[jose.HeaderKey]interface{}{"typ": "jwt"}})
	if err != nil {
		return "", fmt.Errorf("failed to create signer: %v", err)
	}

	payloadBytes, err := json.Marshal(jwtClaims)
	if err != nil {
		return "", err
	}

	jwsObject, err := signer.Sign(payloadBytes)
	if err != nil {
		return "", fmt.Errorf("failed to sign: %v", err)
	}

	jwsString, err := jwsObject.CompactSerialize()
	if err != nil {
		return "", fmt.Errorf("failed to serialize JWS: %v", err)
	}

	return jwsString, nil
}
