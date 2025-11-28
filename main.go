package main

import (
	"fmt"
	"log"
	"time"

	"github.com/georgepadayatti/hkdf/pkg/crypto"
	"github.com/georgepadayatti/hkdf/pkg/eudi"
)

func main() {
	fmt.Println("--- EUDI Wallet HDK + Key Binding Demo ---")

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

	// 3. Batch Issuance Demo (10 Credentials)
	fmt.Println("\n--- Batch Issuance & Verification Demo (10 Iterations) ---")

	for i := uint32(0); i < 10; i++ {
		fmt.Printf("\n[Iteration %d] ----------------------------------------\n", i+1)

		// A. Derive Key
		derivedJWK, blindingFactor, err := holder.DeriveKeyForIssuer(i)
		if err != nil {
			log.Fatalf("Failed to derive key %d: %v", i, err)
		}
		fmt.Printf("  [Holder] Derived Key #%d (HDK Index %d)\n", i, i)

		// B. Issuance (JWS with cnf)
		claims := map[string]interface{}{
			"given_name":  "Erika",
			"family_name": "Mustermann",
			"birthdate":   "1980-01-01",
			"batch_id":    fmt.Sprintf("batch-%d", i),
		}

		jwsString, err := issuer.IssueCredential(holder.DevicePublicKey(), derivedJWK, blindingFactor, claims)
		if err != nil {
			log.Fatalf("Issuance failed: %v", err)
		}
		fmt.Printf("  [Issuer] Issued JWS (bound to derived key).\n")

		// C. Presentation (Add Key Binding JWT)
		nonce := fmt.Sprintf("nonce-%d-%d", i, time.Now().Unix())
		aud := "verifier-example.com"

		presentation, err := holder.CreatePresentationWithKeyBinding(jwsString, i, aud, nonce)
		if err != nil {
			log.Fatalf("Presentation failed: %v", err)
		}
		fmt.Printf("  [Holder] Created Presentation with KB-JWT: %s\n", presentation)

		// D. Verification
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
