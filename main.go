package main

import (
	"fmt"
	"log"
	"time"

	"github.com/georgepadayatti/hierarchical-deterministic-keys/pkg/crypto"
	"github.com/georgepadayatti/hierarchical-deterministic-keys/pkg/eudi"
)

func main() {
	fmt.Println("--- EUDI Wallet HDK + Remote Derivation Demo ---")

	// 1. Setup Infrastructure
	// Create a simulated Wallet Secure Cryptographic Device (WSCD)
	device, err := crypto.NewDevice()
	if err != nil {
		log.Fatalf("Failed to create device: %v", err)
	}
	fmt.Printf("[Device] Initialized P-256 Key.\n")

	// Create an Issuer (e.g. PID Provider)
	issuer, err := eudi.NewIssuer("PID-Provider-01")
	if err != nil {
		log.Fatalf("Failed to create issuer: %v", err)
	}
	fmt.Printf("[Infrastructure] Issuer '%s' ready.\n", issuer.Name)

	// Create a Verifier and trust the Issuer
	verifier := eudi.NewVerifier()
	verifier.AddTrustedIssuer(issuer.Name, &issuer.PrivateKey.PublicKey)
	fmt.Printf("[Infrastructure] Verifier ready (trusts '%s').\n", issuer.Name)

	// 2. Holder Initialization
	holder, err := eudi.NewHolder(device)
	if err != nil {
		log.Fatalf("Failed to init holder: %v", err)
	}
	fmt.Println("[Holder] Initialized with Device.")

	// 3. Establish Remote Context (KEM)
	// Holder sends KEM Public Key to Issuer
	kemPub := holder.GetKEMPublicKey()

	// Issuer processes request and returns Salt + Key Handle
	remoteSalt, keyHandle, err := issuer.HandleRemoteKeyRequest(kemPub)
	if err != nil {
		log.Fatalf("Remote KEM failed: %v", err)
	}
	fmt.Printf("[Infrastructure] Established Remote Context (KEM).\n")

	// Holder processes Key Handle to get the same Salt
	holderSalt, err := holder.DecapSalt(keyHandle)
	if err != nil {
		log.Fatalf("Holder Decap failed: %v", err)
	}

	// Verify Salts match (simulating secure channel check)
	if string(remoteSalt) != string(holderSalt) {
		log.Fatalf("Salt mismatch!")
	}

	// 4. Batch Remote Issuance Demo (10 Credentials)
	fmt.Println("\n--- Batch Remote Issuance & Verification Demo (10 Iterations) ---")

	for i := uint32(0); i < 10; i++ {
		fmt.Printf("\n[Iteration %d] ----------------------------------------\n", i+1)

		// A. Issuer Derives Key Remotely and Issues Credential
		claims := map[string]interface{}{
			"given_name":  "Erika",
			"family_name": "Mustermann",
			"birthdate":   "1980-01-01",
			"batch_id":    fmt.Sprintf("batch-%d", i),
		}

		// Issuer derives the key using Device Public Key + Remote Salt
		// Note: Issuer needs to know Device Public Key. In a real flow, this is shared during registration/attestation.
		jwsString, err := issuer.IssueRemoteCredential(holder.DevicePublicKey(), remoteSalt, i, claims)
		if err != nil {
			log.Fatalf("Issuance failed: %v", err)
		}
		fmt.Printf("  [Issuer] Issued JWS (bound to remotely derived key).\n")

		// B. Holder Derives Key Locally and Creates Presentation
		nonce := fmt.Sprintf("nonce-%d-%d", i, time.Now().Unix())
		aud := "verifier-example.com"

		// Holder uses the Key Handle (via decapped salt) to reconstruct private key
		presentation, err := holder.CreatePresentationForRemoteCredential(jwsString, holderSalt, i, aud, nonce)
		if err != nil {
			log.Fatalf("Presentation failed: %v", err)
		}
		fmt.Printf("  [Holder] Created Presentation with KB-JWT: %s\n", presentation)

		// C. Verification
		verifiedClaims, err := verifier.VerifyPresentationWithKeyBinding(presentation, nonce, aud)
		if err != nil {
			log.Fatalf("Verification failed: %v", err)
		}

		fmt.Printf("  [Verifier] Verification Successful!\n")
		fmt.Printf("    Batch ID: %v\n", verifiedClaims["batch_id"])
		fmt.Printf("    Holder Bound Key: Confirmed ownership via KB-JWT.\n")
	}

	fmt.Println("\n--- Demo Completed Successfully ---")
}
