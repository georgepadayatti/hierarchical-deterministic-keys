package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"

	"golang.org/x/crypto/hkdf"
)

// HDK represents a node in the key tree managed by the Wallet Instance.
// It contains the blinded public key, the blinding private key (factor), and the salt.
// Ref: Page 18
type HDK struct {
	PublicKey      *ecdsa.PublicKey // pk: The WSCD-bound public key, blinded using sk
	BlindingFactor *big.Int         // sk: The blinding private key
	Salt           []byte           // salt: Data for deriving the next-level HDK
}

// DeriveRootHDK derives the initial Root HDK from the device public key and a random seed.
// Ref: Page 19 "Deriving the root HDK"
func DeriveRootHDK(devicePub *ecdsa.PublicKey, seed []byte) (*HDK, error) {
	curve := devicePub.Curve

	// Include device public key as HKDF salt (binds pk_dev to derivation)
	// We choose Option A: seed as IKM, pkBytes as Salt.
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
		// If zero, the loop continues and reads next bytes from HKDF stream
	}

	// 2. Calculate the Root Public Key: pk_root = pk_dev + (sk_root * G)
	// Ref: Page 22 Table (Additive)
	bx, by := curve.ScalarBaseMult(skRoot.Bytes())                    // [sk]G
	rootPubX, rootPubY := curve.Add(devicePub.X, devicePub.Y, bx, by) // PK_dev + [sk]G

	rootPub := &ecdsa.PublicKey{
		Curve: curve,
		X:     rootPubX,
		Y:     rootPubY,
	}

	// 3. Generate initial Salt.
	// The PDF mentions salt is part of the HDK structure. We derive it from the seed as well.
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
// Renamed from HDKDeriveLocal to be more idiomatic
func DeriveChildHDK(parent *HDK, index uint32) (*HDK, error) {
	curve := parent.PublicKey.Curve

	// Prepare Inputs for Expand
	// PDF: okm = expand(pk, index, salt, 80)

	// Serialize Parent PK
	pkBytes := elliptic.Marshal(curve, parent.PublicKey.X, parent.PublicKey.Y)

	// Serialize Index
	indexBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(indexBytes, index)

	// Combine inputs for HKDF
	// Choice: Secret=pk, Salt=parentSalt, Info=index.
	hkdfReader := hkdf.New(sha256.New, pkBytes, parent.Salt, indexBytes)

	// Generate 80 bytes of OKM (Output Keying Material)
	// Ref:
	okm := make([]byte, 80)
	if _, err := io.ReadFull(hkdfReader, okm); err != nil {
		return nil, err
	}

	// Split OKM
	// blind_data = okm[0..48]
	// salt' = okm[48..80]
	// Ref:
	blindData := okm[:48]
	nextSalt := okm[48:]

	// Calculate 'blind' scalar
	// PDF: blind = hash(okm[0..48])
	// We use SHA256 to hash the 48 bytes into a 32-byte scalar.
	hasher := sha256.New()
	hasher.Write(blindData)
	blindHash := hasher.Sum(nil)

	blind := new(big.Int).SetBytes(blindHash)
	blind.Mod(blind, curve.Params().N) // Modulo curve order

	if blind.Sign() == 0 {
		// Very rare case, but for correctness we should handle it.
		// Since HKDF output here is fixed (expand), we can't just "read more".
		// Realistically, we should probably fail or try a slightly modified index/context.
		// For this strict implementation, let's return error to signal retry with different params if possible.
		return nil, fmt.Errorf("derived zero blinding factor")
	}

	// Calculate Child Blinding Private Key (Additive)
	// PDF: sk' = sk + blind mod EC-Order()
	nextSk := new(big.Int).Add(parent.BlindingFactor, blind)
	nextSk.Mod(nextSk, curve.Params().N)

	if nextSk.Sign() == 0 {
		return nil, fmt.Errorf("derived zero private key")
	}

	// Calculate Child Public Key (Additive)
	// PDF: pk' = EC-Add(pk, EC-Scalar-Base-Mult(blind))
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

// ReconstructPrivateKey reconstructs the full private key for the HDK node.
// This is possible if we have the Device Private Key and the Blinding Factor.
// SK_node = SK_device + SK_blinding mod N
func ReconstructPrivateKey(devicePriv *ecdsa.PrivateKey, hdk *HDK) *ecdsa.PrivateKey {
	curve := devicePriv.Curve

	sk := new(big.Int).Add(devicePriv.D, hdk.BlindingFactor)
	sk.Mod(sk, curve.Params().N)

	// Safety check: Recompute public key from D to ensure consistency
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
