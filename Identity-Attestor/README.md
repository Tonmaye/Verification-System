# Attestation Registry Smart Contract

## Overview

The Attestation Registry is a robust smart contract built on the Stacks blockchain that enables the creation, management, and verification of digital attestations. This system provides a decentralized framework for issuing verifiable credentials, certifications, and claims with built-in schema management, delegation capabilities, and revocation mechanisms.

## Features

- **Schema Management**: Define reusable attestation templates with custom data structures
- **Attestation Creation**: Issue attestations to recipients based on predefined schemas
- **Authorization System**: Control who can create attestations through an authorization mechanism
- **Delegation Framework**: Allow authorized attestors to delegate their authority to others
- **Revocation Support**: Revoke attestations when needed (if schema permits)
- **Expiration Handling**: Set time-based expiration for attestations
- **Batch Operations**: Create multiple attestations in a single transaction
- **Emergency Controls**: Pause/unpause contract functionality
- **Comprehensive Indexing**: Track attestations by recipient and attestor

## Contract Architecture

### Data Variables

- `attestation-nonce`: Counter for unique attestation IDs
- `schema-nonce`: Counter for unique schema IDs
- `contract-paused`: Emergency pause state

### Data Maps

#### Schemas
Stores attestation schema definitions with the following properties:
- `creator`: Principal who created the schema
- `name`: Schema name (64 characters max)
- `description`: Schema description (256 characters max)
- `schema-data`: JSON schema definition (1024 characters max)
- `revocable`: Whether attestations using this schema can be revoked
- `created-at`: Block height when schema was created

#### Attestations
Stores individual attestation records:
- `schema-id`: Reference to the schema used
- `attestor`: Principal who created the attestation
- `recipient`: Principal receiving the attestation
- `data`: Attestation data (2048 characters max)
- `expiration`: Block height when attestation expires (0 for no expiration)
- `revocable`: Whether this attestation can be revoked
- `revoked`: Current revocation status
- `created-at`: Block height when attestation was created
- `revoked-at`: Block height when revoked (if applicable)

#### Other Maps
- `authorized-attestors`: Tracks authorized attestation creators
- `delegations`: Manages delegation relationships
- `recipient-attestation-index`: Index of attestations by recipient
- `attestor-attestation-index`: Index of attestations by attestor
- `schema-attestation-count`: Count of attestations per schema

## Functions

### Read-Only Functions

#### Administrative
- `get-contract-owner()`: Returns contract owner principal
- `is-paused()`: Check if contract is paused
- `get-attestation-nonce()`: Get current attestation counter
- `get-schema-nonce()`: Get current schema counter

#### Schema Operations
- `get-schema(schema-id)`: Retrieve schema by ID
- `get-schema-attestation-count(schema-id)`: Get attestation count for schema

#### Attestation Operations
- `get-attestation(attestation-id)`: Retrieve attestation by ID
- `is-attestation-valid(attestation-id)`: Check if attestation is valid (not revoked/expired)
- `has-attestation(recipient, attestation-id)`: Check if recipient has specific attestation

#### Authorization
- `is-authorized-attestor(attestor)`: Check if principal is authorized
- `get-attestor-info(attestor)`: Get authorization details
- `get-delegation(delegator, delegate)`: Get delegation details
- `is-delegation-active(delegator, delegate)`: Check if delegation is active

### Public Functions

#### Authorization Management
```clarity
(authorize-attestor (attestor principal))
```
Owner-only function to authorize a new attestor.

```clarity
(revoke-attestor (attestor principal))
```
Owner-only function to revoke attestor authorization.

#### Schema Management
```clarity
(create-schema (name string-ascii) (description string-ascii) (schema-data string-utf8) (revocable bool))
```
Create a new attestation schema. Caller must be an authorized attestor.

#### Attestation Management
```clarity
(create-attestation (schema-id uint) (recipient principal) (data string-utf8) (expiration uint))
```
Create a new attestation. Caller must be authorized or delegated.

Parameters:
- `schema-id`: ID of the schema to use
- `recipient`: Principal receiving the attestation
- `data`: Attestation data conforming to schema
- `expiration`: Block height when attestation expires (0 for never)

```clarity
(revoke-attestation (attestation-id uint))
```
Revoke an attestation. Only the original attestor can revoke.

```clarity
(verify-attestation (attestation-id uint))
```
Verify that an attestation is valid (not revoked and not expired).

```clarity
(verify-recipient-attestation (recipient principal) (attestation-id uint))
```
Verify that a recipient has a valid attestation.

#### Batch Operations
```clarity
(batch-create-attestations (schema-id uint) (recipients list) (data-list list) (expiration uint))
```
Create up to 50 attestations in a single transaction.

#### Delegation Management
```clarity
(create-delegation (delegate principal) (expires-at uint))
```
Delegate attestation creation authority to another principal.

```clarity
(revoke-delegation (delegate principal))
```
Revoke a previously created delegation.

#### Emergency Controls
```clarity
(pause-contract)
```
Owner-only function to pause all contract operations.

```clarity
(unpause-contract)
```
Owner-only function to resume contract operations.

## Error Codes

| Code | Constant | Description |
|------|----------|-------------|
| u100 | err-owner-only | Operation restricted to contract owner |
| u101 | err-not-found | Resource not found |
| u102 | err-already-exists | Resource already exists |
| u103 | err-unauthorized | Caller not authorized |
| u104 | err-expired | Attestation has expired |
| u105 | err-revoked | Attestation has been revoked |
| u106 | err-invalid-schema | Invalid schema reference or data |
| u107 | err-invalid-expiration | Invalid expiration value |
| u108 | err-invalid-recipient | Invalid recipient principal |
| u109 | err-invalid-data | Invalid data format or content |
| u110 | err-attestor-not-authorized | Attestor not authorized |
| u111 | err-invalid-principal | Invalid principal address |
| u112 | err-invalid-description | Invalid description |