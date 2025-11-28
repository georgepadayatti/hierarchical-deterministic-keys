package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"

	"golang.org/x/crypto/hkdf"
)

// HDK represents a node in the key tree managed by the Wallet Instance.
type HDK struct {
	PublicKey      *ecdsa.PublicKey // pk: The WSCD-bound public key, blinded using sk
	BlindingFactor *big.Int         // sk: The blinding private key
	Salt           []byte           // salt: Data for deriving the next-level HDK
}

// DeriveRootHDK derives the initial Root HDK from the device public key and a random seed.
func DeriveRootHDK(devicePub *ecdsa.PublicKey, seed []byte) (*HDK, error) {
	curve := devicePub.Curve

	// Include device public key as HKDF salt (binds pk_dev to derivation)
	pkBytes := elliptic.Marshal(curve, devicePub.X, devicePub.Y)
	hkdfReader := hkdf.New(sha256.New, seed, pkBytes, []byte("HDK-Root-Derivation"))

	n := curve.Params().N
	scalarLen := (n.BitLen() + 7) / 8

	// derive sk_root
	skRootBytes := make([]byte, scalarLen)

	// Retry loop for valid scalar
	var skRoot *big.Int
	for {
		if _, err := io.ReadFull(hkdfReader, skRootBytes); err != nil {
			return nil, err
		}
		skRoot = new(big.Int).SetBytes(skRootBytes)
		skRoot.Mod(skRoot, n)

		if skRoot.Sign() != 0 {
			break
		}
	}

	bx, by := curve.ScalarBaseMult(skRoot.Bytes())                    // [sk]G
	rootPubX, rootPubY := curve.Add(devicePub.X, devicePub.Y, bx, by) // PK_dev + [sk]G

	rootPub := &ecdsa.PublicKey{
		Curve: curve,
		X:     rootPubX,
		Y:     rootPubY,
	}

	// derive salt
	salt := make([]byte, 32)
	if _, err := io.ReadFull(hkdfReader, salt); err != nil {
		return nil, err
	}

	return &HDK{
		PublicKey:      rootPub,
		BlindingFactor: skRoot,
		Salt:           salt,
	}, nil
}

// DeriveChildHDK implements the derivation logic described on Page 20.
func DeriveChildHDK(parent *HDK, index uint32) (*HDK, error) {
	curve := parent.PublicKey.Curve

	pkBytes := elliptic.Marshal(curve, parent.PublicKey.X, parent.PublicKey.Y)
	indexBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(indexBytes, index)

	// Choice: Secret=pk, Salt=parentSalt, Info=index.
	hkdfReader := hkdf.New(sha256.New, pkBytes, parent.Salt, indexBytes)

	okm := make([]byte, 80)
	if _, err := io.ReadFull(hkdfReader, okm); err != nil {
		return nil, err
	}

	blindData := okm[:48]
	nextSalt := okm[48:]

	// Calculate 'blind' scalar
	hasher := sha256.New()
	hasher.Write(blindData)
	blindHash := hasher.Sum(nil)

	blind := new(big.Int).SetBytes(blindHash)
	blind.Mod(blind, curve.Params().N)

	if blind.Sign() == 0 {
		return nil, fmt.Errorf("derived zero blinding factor")
	}

	// Calculate Child Blinding Private Key (Additive)
	nextSk := new(big.Int).Add(parent.BlindingFactor, blind)
	nextSk.Mod(nextSk, curve.Params().N)

	if nextSk.Sign() == 0 {
		return nil, fmt.Errorf("derived zero private key")
	}

	// Calculate Child Public Key (Additive)
	bx, by := curve.ScalarBaseMult(blind.Bytes())                                   // blind * G
	nextPubX, nextPubY := curve.Add(parent.PublicKey.X, parent.PublicKey.Y, bx, by) // pk + blind*G

	nextPub := &ecdsa.PublicKey{
		Curve: curve,
		X:     nextPubX,
		Y:     nextPubY,
	}

	return &HDK{
		PublicKey:      nextPub,
		BlindingFactor: nextSk,
		Salt:           nextSalt,
	}, nil
}

// DHKEM_Encap generates an ephemeral key pair and shared secret.
// In standard DHKEM, this uses the recipient's public key.
// For HDK remote derivation, the Holder provides a KEM Public Key (pkR).
// The Issuer (Sender) computes:
// (skE, pkE) = GenerateKeyPair()
// shared_secret = DH(skE, pkR) -> refined via KDF
// ciphertext = pkE
// Returns: shared_secret (salt), ciphertext (key handle)
func DHKEM_Encap(pkR *ecdsa.PublicKey) ([]byte, []byte, error) {
	curve := pkR.Curve

	// 1. Generate Ephemeral Key (Issuer side)
	skE, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	// 2. Compute DH Shared Secret
	// Z = scalarMult(pkR, skE)
	zX, _ := curve.ScalarMult(pkR.X, pkR.Y, skE.D.Bytes())

	// 3. Derive Shared Secret (Salt) using HKDF
	// In DHKEM (RFC 9180), KDF(Z || info)
	// We use simple HKDF here for the "salt"
	zBytes := zX.Bytes()
	hkdfReader := hkdf.New(sha256.New, zBytes, nil, []byte("HDK-Remote-Salt"))

	salt := make([]byte, 32)
	if _, err := io.ReadFull(hkdfReader, salt); err != nil {
		return nil, nil, err
	}

	// 4. Ciphertext is the Ephemeral Public Key (serialized)
	ciphertext := elliptic.Marshal(curve, skE.PublicKey.X, skE.PublicKey.Y)

	return salt, ciphertext, nil
}

// DHKEM_Decap recovers the shared secret (salt) using the recipient's private key.
// Holder (Recipient) computes:
// shared_secret = DH(skR, pkE) -> refined via KDF
func DHKEM_Decap(skR *ecdsa.PrivateKey, ciphertext []byte) ([]byte, error) {
	curve := skR.Curve

	// 1. Parse Ciphertext (pkE)
	x, y := elliptic.Unmarshal(curve, ciphertext)
	if x == nil {
		return nil, fmt.Errorf("invalid ciphertext (ephemeral public key)")
	}

	// 2. Compute DH Shared Secret
	// Z = scalarMult(pkE, skR)
	zX, _ := curve.ScalarMult(x, y, skR.D.Bytes())

	// 3. Derive Shared Secret (Salt) using HKDF
	zBytes := zX.Bytes()
	hkdfReader := hkdf.New(sha256.New, zBytes, nil, []byte("HDK-Remote-Salt"))

	salt := make([]byte, 32)
	if _, err := io.ReadFull(hkdfReader, salt); err != nil {
		return nil, err
	}

	return salt, nil
}

// DeriveRemoteChildHDK is similar to DeriveChildHDK but takes an explicit Salt
// derived from the KEM, instead of deriving it from the parent.
func DeriveRemoteChildHDK(parentPubKey *ecdsa.PublicKey, remoteSalt []byte, index uint32) (*HDK, error) {
	curve := parentPubKey.Curve

	// Prepare Inputs
	pkBytes := elliptic.Marshal(curve, parentPubKey.X, parentPubKey.Y)
	indexBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(indexBytes, index)

	// Combine inputs for HKDF (Salt provided by Issuer)
	hkdfReader := hkdf.New(sha256.New, pkBytes, remoteSalt, indexBytes)

	okm := make([]byte, 80)
	if _, err := io.ReadFull(hkdfReader, okm); err != nil {
		return nil, err
	}

	blindData := okm[:48]
	nextSalt := okm[48:]

	// Calculate 'blind' scalar
	hasher := sha256.New()
	hasher.Write(blindData)
	blindHash := hasher.Sum(nil)

	blind := new(big.Int).SetBytes(blindHash)
	blind.Mod(blind, curve.Params().N)

	if blind.Sign() == 0 {
		return nil, fmt.Errorf("derived zero blinding factor")
	}

	// For REMOTE derivation (Issuer side), we only compute the Public Key.
	// pk' = pk + blind*G
	bx, by := curve.ScalarBaseMult(blind.Bytes())
	nextPubX, nextPubY := curve.Add(parentPubKey.X, parentPubKey.Y, bx, by)

	nextPub := &ecdsa.PublicKey{
		Curve: curve,
		X:     nextPubX,
		Y:     nextPubY,
	}

	// Note: Issuer doesn't know BlindingFactor, so it is nil/unknown here.
	// But for local simulation or full HDK struct, we return what we have.
	// Issuer also returns nextSalt for further derivation if needed.

	return &HDK{
		PublicKey:      nextPub,
		BlindingFactor: blind, // This is just the blind for THIS level, not total blind
		Salt:           nextSalt,
	}, nil
}

func ReconstructPrivateKey(devicePriv *ecdsa.PrivateKey, hdk *HDK) *ecdsa.PrivateKey {
	curve := devicePriv.Curve

	sk := new(big.Int).Add(devicePriv.D, hdk.BlindingFactor)
	sk.Mod(sk, curve.Params().N)

	pubX, pubY := curve.ScalarBaseMult(sk.Bytes())

	return &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{
			Curve: curve,
			X:     pubX,
			Y:     pubY,
		},
		D: sk,
	}
}
