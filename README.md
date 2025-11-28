# Hierarchical Deterministic Keys (HDK) for EUDI Wallets

**An Implementation of draft-dijkhuis-cfrg-hdkeys-05 for Secure, Unlinkable Digital Identity.**

[![Go Report Card](https://goreportcard.com/badge/github.com/georgepadayatti/hierarchical-deterministic-keys)](https://goreportcard.com/report/github.com/georgepadayatti/hierarchical-deterministic-keys)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

**WARNING: PROOF OF CONCEPT - NOT FOR PRODUCTION USE**

This repository provides a reference implementation (PoC) of the **Hierarchical Deterministic Keys (HDK)** standard, specifically tailored for the **European Digital Identity (EUDI) Wallet** ecosystem. It demonstrates advanced cryptographic techniques for privacy-preserving identity management, including batch issuance and unlinkable presentations.

## Overview

Hierarchical Deterministic Keys (HDK) solve a critical privacy challenge in digital identity: how to issue and verify credentials without allowing verifiers to correlate a user's activity across different services.

This project implements the **Remote HDK Protocol** as defined in the IETF draft:
> **[draft-dijkhuis-cfrg-hdkeys-05](https://www.ietf.org/archive/id/draft-dijkhuis-cfrg-hdkeys-05.html)**

Specifically, it showcases the **HDK-ECDSA-P256add** instantiation (Additive Blinding with ECDSA on P-256), offering a practical blueprint for EUDI Wallet providers and issuers.

### Key Features

*   **Remote HDK Protocol**: Securely establish a cryptographic context between Issuer and Wallet using **Key Encapsulation (DHKEM)**.
*   **Automated Batch Issuance**: Issuers can autonomously derive thousands of unique public keys for a user from a single handshake, enabling efficient batch credentialing.
*   **Unlinkable Presentations**: Every credential uses a unique, mathematically unrelated public key. Verifiers cannot link two presentations to the same user.
*   **Secure Device Simulation**: Demonstrates how a **Wallet Secure Cryptographic Device (WSCD)** manages root keys that never leave the secure hardware boundary.
*   **Key Binding (OpenID4VP)**: Implements Holder Binding using **Key Binding JWTs (KB-JWT)**, ensuring only the legitimate wallet owner can present the credentials.

## Quick Start

### Prerequisites
*   Go 1.24+

### Running the Demo

Clone the repository and run the main demonstration:

```bash
git clone https://github.com/georgepadayatti/hierarchical-deterministic-keys.git
cd hierarchical-deterministic-keys
go run main.go
```

### What Happens in the Demo?
1.  **Initialization**: A simulated Wallet Device and Issuer are created.
2.  **Handshake**: The Wallet and Issuer perform a Remote HDK handshake (KEM) to establish a shared secret salt.
3.  **Batch Issuance**: The Issuer autonomously derives 10 unique keys and issues 10 unlinkable credentials.
4.  **Presentation & Verification**: The Wallet proves possession of the private keys for each credential to a Verifier using KB-JWTs.

## Technical Architecture

### Components
*   **pkg/crypto**: Core HDK cryptographic primitives (HKDF, Elliptic Curve operations, KEM).
*   **pkg/eudi**: EUDI-specific logic for Holders, Issuers, and Verifiers.

### Supported Standards
*   **HDK**: [draft-dijkhuis-cfrg-hdkeys-05](https://www.ietf.org/archive/id/draft-dijkhuis-cfrg-hdkeys-05.html)
*   **Key Binding**: OpenID for Verifiable Presentations (OpenID4VP).
*   **Cryptography**: NIST P-256, ECDSA, HKDF, SHA-256.

## Security Disclaimer

This software is provided **"as is"**, without warranty of any kind. It is intended for **educational and experimental purposes only**.
*   **Implementation Correctness**: While aligned with the draft spec, strict adherence and side-channel resistance are not guaranteed.
*   **Production Use**: The cryptographic operations have **not been audited**. Do not use in production systems handling real sensitive data.
*   **Liability**: The authors and contributors are not liable for any damages or security breaches resulting from the use of this code.

## License

This project is licensed under the MIT License - see the LICENSE file for details.
