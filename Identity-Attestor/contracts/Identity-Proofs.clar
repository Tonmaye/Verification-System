;; Attestation Registry Smart Contract
;; A robust system for creating, managing, and verifying attestations

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-already-exists (err u102))
(define-constant err-unauthorized (err u103))
(define-constant err-expired (err u104))
(define-constant err-revoked (err u105))
(define-constant err-invalid-schema (err u106))
(define-constant err-invalid-expiration (err u107))
(define-constant err-invalid-recipient (err u108))
(define-constant err-invalid-data (err u109))
(define-constant err-attestor-not-authorized (err u110))
(define-constant err-invalid-principal (err u111))
(define-constant err-invalid-description (err u112))

;; Data Variables
(define-data-var attestation-nonce uint u0)
(define-data-var schema-nonce uint u0)
(define-data-var contract-paused bool false)

;; Data Maps

;; Schema Definition: defines the structure and metadata for attestation types
(define-map schemas
    uint
    {
        creator: principal,
        name: (string-ascii 64),
        description: (string-ascii 256),
        schema-data: (string-utf8 1024),
        revocable: bool,
        created-at: uint
    }
)

;; Attestation Storage: stores individual attestations
(define-map attestations
    uint
    {
        schema-id: uint,
        attestor: principal,
        recipient: principal,
        data: (string-utf8 2048),
        expiration: uint,
        revocable: bool,
        revoked: bool,
        created-at: uint,
        revoked-at: (optional uint)
    }
)

;; Attestor Authorization: tracks who can create attestations
(define-map authorized-attestors
    principal
    {
        authorized: bool,
        authorized-at: uint,
        authorized-by: principal
    }
)

;; Delegation Map: allows attestors to delegate authority
(define-map delegations
    { delegator: principal, delegate: principal }
    {
        active: bool,
        expires-at: uint,
        created-at: uint
    }
)

;; Recipient Attestation Index: tracks attestations by recipient
(define-map recipient-attestation-index
    { recipient: principal, attestation-id: uint }
    bool
)

;; Attestor Attestation Index: tracks attestations by attestor
(define-map attestor-attestation-index
    { attestor: principal, attestation-id: uint }
    bool
)

;; Schema Attestation Count: tracks number of attestations per schema
(define-map schema-attestation-count
    uint
    uint
)

;; Read-only functions

;; Get contract owner
(define-read-only (get-contract-owner)
    contract-owner
)

;; Check if contract is paused
(define-read-only (is-paused)
    (var-get contract-paused)
)

;; Get current attestation nonce
(define-read-only (get-attestation-nonce)
    (var-get attestation-nonce)
)

;; Get current schema nonce
(define-read-only (get-schema-nonce)
    (var-get schema-nonce)
)

;; Get schema by ID
(define-read-only (get-schema (schema-id uint))
    (map-get? schemas schema-id)
)

;; Get attestation by ID
(define-read-only (get-attestation (attestation-id uint))
    (map-get? attestations attestation-id)
)

;; Check if an attestation is valid (not revoked and not expired)
(define-read-only (is-attestation-valid (attestation-id uint))
    (match (map-get? attestations attestation-id)
        attestation (ok (and 
            (not (get revoked attestation))
            (or 
                (is-eq (get expiration attestation) u0)
                (> (get expiration attestation) stacks-block-height)
            )
        ))
        (err err-not-found)
    )
)

;; Check if a principal is an authorized attestor
(define-read-only (is-authorized-attestor (attestor principal))
    (default-to 
        false 
        (get authorized (map-get? authorized-attestors attestor))
    )
)

;; Get delegation status
(define-read-only (get-delegation (delegator principal) (delegate principal))
    (map-get? delegations { delegator: delegator, delegate: delegate })
)

;; Check if delegation is active
(define-read-only (is-delegation-active (delegator principal) (delegate principal))
    (match (map-get? delegations { delegator: delegator, delegate: delegate })
        delegation (ok (and 
            (get active delegation)
            (or 
                (is-eq (get expires-at delegation) u0)
                (> (get expires-at delegation) stacks-block-height)
            )
        ))
        (ok false)
    )
)

;; Check if recipient has attestation
(define-read-only (has-attestation (recipient principal) (attestation-id uint))
    (default-to 
        false 
        (map-get? recipient-attestation-index { recipient: recipient, attestation-id: attestation-id })
    )
)

;; Get attestation count for schema
(define-read-only (get-schema-attestation-count (schema-id uint))
    (default-to u0 (map-get? schema-attestation-count schema-id))
)

;; Get authorization info
(define-read-only (get-attestor-info (attestor principal))
    (map-get? authorized-attestors attestor)
)

;; Private functions

;; Increment attestation nonce
(define-private (increment-attestation-nonce)
    (let ((current-nonce (var-get attestation-nonce)))
        (var-set attestation-nonce (+ current-nonce u1))
        current-nonce
    )
)

;; Increment schema nonce
(define-private (increment-schema-nonce)
    (let ((current-nonce (var-get schema-nonce)))
        (var-set schema-nonce (+ current-nonce u1))
        current-nonce
    )
)

;; Increment schema attestation count
(define-private (increment-schema-count (schema-id uint))
    (let ((current-count (get-schema-attestation-count schema-id)))
        (map-set schema-attestation-count schema-id (+ current-count u1))
        true
    )
)

;; Check if caller is authorized (either authorized attestor or active delegate)
(define-private (check-attestor-authorization (attestor principal))
    (or 
        (is-authorized-attestor attestor)
        (unwrap! (is-delegation-active tx-sender attestor) false)
    )
)

;; Validate principal is not contract owner or tx-sender
(define-private (validate-principal (principal-to-check principal))
    (and 
        (not (is-eq principal-to-check contract-owner))
        (not (is-eq principal-to-check tx-sender))
    )
)

;; Public functions

;; Initialize - only owner can authorize initial attestors
(define-public (authorize-attestor (attestor principal))
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (asserts! (not (var-get contract-paused)) err-unauthorized)
        ;; Validate attestor principal
        (asserts! (not (is-eq attestor contract-owner)) err-invalid-principal)
        (asserts! (not (is-eq attestor tx-sender)) err-invalid-principal)
        (ok (map-set authorized-attestors
            attestor
            {
                authorized: true,
                authorized-at: stacks-block-height,
                authorized-by: tx-sender
            }
        ))
    )
)

;; Revoke attestor authorization
(define-public (revoke-attestor (attestor principal))
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        ;; Validate attestor exists
        (asserts! (is-some (map-get? authorized-attestors attestor)) err-not-found)
        (ok (map-set authorized-attestors
            attestor
            {
                authorized: false,
                authorized-at: stacks-block-height,
                authorized-by: tx-sender
            }
        ))
    )
)

;; Create a new schema
(define-public (create-schema 
    (name (string-ascii 64))
    (description (string-ascii 256))
    (schema-data (string-utf8 1024))
    (revocable bool))
    (let
        (
            (schema-id (increment-schema-nonce))
        )
        (asserts! (not (var-get contract-paused)) err-unauthorized)
        (asserts! (is-authorized-attestor tx-sender) err-attestor-not-authorized)
        ;; Validate all string inputs
        (asserts! (> (len name) u0) err-invalid-schema)
        (asserts! (> (len description) u0) err-invalid-description)
        (asserts! (> (len schema-data) u0) err-invalid-schema)
        (ok (map-set schemas
            schema-id
            {
                creator: tx-sender,
                name: name,
                description: description,
                schema-data: schema-data,
                revocable: revocable,
                created-at: stacks-block-height
            }
        ))
    )
)

;; Create an attestation
(define-public (create-attestation
    (schema-id uint)
    (recipient principal)
    (data (string-utf8 2048))
    (expiration uint))
    (let
        (
            (attestation-id (increment-attestation-nonce))
            (schema (unwrap! (map-get? schemas schema-id) err-invalid-schema))
            (schema-revocable (get revocable schema))
        )
        (asserts! (not (var-get contract-paused)) err-unauthorized)
        (asserts! (check-attestor-authorization tx-sender) err-attestor-not-authorized)
        ;; Validate schema-id exists (already done by unwrap above)
        (asserts! (> schema-id u0) err-invalid-schema)
        ;; Validate recipient
        (asserts! (not (is-eq recipient contract-owner)) err-invalid-recipient)
        (asserts! (not (is-eq recipient tx-sender)) err-invalid-recipient)
        ;; Validate data
        (asserts! (> (len data) u0) err-invalid-data)
        ;; Validate expiration
        (asserts! (or (is-eq expiration u0) (> expiration stacks-block-height)) err-invalid-expiration)
        
        ;; Store the attestation
        (map-set attestations
            attestation-id
            {
                schema-id: schema-id,
                attestor: tx-sender,
                recipient: recipient,
                data: data,
                expiration: expiration,
                revocable: schema-revocable,
                revoked: false,
                created-at: stacks-block-height,
                revoked-at: none
            }
        )
        
        ;; Update indices
        (map-set recipient-attestation-index 
            { recipient: recipient, attestation-id: attestation-id }
            true
        )
        (map-set attestor-attestation-index
            { attestor: tx-sender, attestation-id: attestation-id }
            true
        )
        
        ;; Increment schema count
        (increment-schema-count schema-id)
        
        ;; Print event
        (print {
            event: "attestation-created",
            attestation-id: attestation-id,
            schema-id: schema-id,
            attestor: tx-sender,
            recipient: recipient,
            block-height: stacks-block-height
        })
        
        (ok attestation-id)
    )
)

;; Revoke an attestation
(define-public (revoke-attestation (attestation-id uint))
    (let
        (
            (attestation (unwrap! (map-get? attestations attestation-id) err-not-found))
        )
        (asserts! (not (var-get contract-paused)) err-unauthorized)
        (asserts! (get revocable attestation) err-unauthorized)
        (asserts! (not (get revoked attestation)) err-revoked)
        (asserts! (is-eq tx-sender (get attestor attestation)) err-unauthorized)
        
        (ok (map-set attestations
            attestation-id
            (merge attestation {
                revoked: true,
                revoked-at: (some stacks-block-height)
            })
        ))
    )
)

;; Create a delegation
(define-public (create-delegation (delegate principal) (expires-at uint))
    (begin
        (asserts! (not (var-get contract-paused)) err-unauthorized)
        (asserts! (is-authorized-attestor tx-sender) err-attestor-not-authorized)
        ;; Validate delegate principal
        (asserts! (not (is-eq tx-sender delegate)) err-unauthorized)
        (asserts! (not (is-eq contract-owner delegate)) err-invalid-principal)
        ;; Validate expiration
        (asserts! (or (is-eq expires-at u0) (> expires-at stacks-block-height)) err-invalid-expiration)
        
        (ok (map-set delegations
            { delegator: tx-sender, delegate: delegate }
            {
                active: true,
                expires-at: expires-at,
                created-at: stacks-block-height
            }
        ))
    )
)

;; Revoke a delegation
(define-public (revoke-delegation (delegate principal))
    (let
        (
            (delegation (unwrap! 
                (map-get? delegations { delegator: tx-sender, delegate: delegate })
                err-not-found
            ))
        )
        (asserts! (not (var-get contract-paused)) err-unauthorized)
        ;; Validate delegate exists in delegation map (already done by unwrap above)
        (asserts! (not (is-eq delegate contract-owner)) err-invalid-principal)
        (ok (map-set delegations
            { delegator: tx-sender, delegate: delegate }
            (merge delegation { active: false })
        ))
    )
)

;; Batch create attestations
(define-public (batch-create-attestations
    (schema-id uint)
    (recipients (list 50 principal))
    (data-list (list 50 (string-utf8 2048)))
    (expiration uint))
    (begin
        (asserts! (not (var-get contract-paused)) err-unauthorized)
        (asserts! (check-attestor-authorization tx-sender) err-attestor-not-authorized)
        ;; Validate inputs
        (asserts! (is-eq (len recipients) (len data-list)) err-invalid-data)
        (asserts! (> (len recipients) u0) err-invalid-data)
        ;; Validate schema exists
        (asserts! (is-some (map-get? schemas schema-id)) err-invalid-schema)
        
        (ok (map create-attestation-helper
            recipients
            data-list
            (list 
                schema-id schema-id schema-id schema-id schema-id
                schema-id schema-id schema-id schema-id schema-id
                schema-id schema-id schema-id schema-id schema-id
                schema-id schema-id schema-id schema-id schema-id
                schema-id schema-id schema-id schema-id schema-id
                schema-id schema-id schema-id schema-id schema-id
                schema-id schema-id schema-id schema-id schema-id
                schema-id schema-id schema-id schema-id schema-id
                schema-id schema-id schema-id schema-id schema-id
                schema-id schema-id schema-id schema-id schema-id
            )
            (list 
                expiration expiration expiration expiration expiration
                expiration expiration expiration expiration expiration
                expiration expiration expiration expiration expiration
                expiration expiration expiration expiration expiration
                expiration expiration expiration expiration expiration
                expiration expiration expiration expiration expiration
                expiration expiration expiration expiration expiration
                expiration expiration expiration expiration expiration
                expiration expiration expiration expiration expiration
                expiration expiration expiration expiration expiration
            )
        ))
    )
)

;; Helper for batch creation
(define-private (create-attestation-helper 
    (recipient principal)
    (data (string-utf8 2048))
    (schema-id uint)
    (expiration uint))
    (unwrap-panic (create-attestation schema-id recipient data expiration))
)

;; Pause contract (emergency)
(define-public (pause-contract)
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (var-set contract-paused true)
        (ok true)
    )
)

;; Unpause contract
(define-public (unpause-contract)
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (var-set contract-paused false)
        (ok true)
    )
)

;; Verify attestation with full validation
(define-public (verify-attestation (attestation-id uint))
    (let
        (
            (attestation (unwrap! (map-get? attestations attestation-id) err-not-found))
        )
        (asserts! (not (get revoked attestation)) err-revoked)
        (asserts! (or 
            (is-eq (get expiration attestation) u0)
            (> (get expiration attestation) stacks-block-height)
        ) err-expired)
        (ok true)
    )
)

;; Get attestations for recipient (verification helper)
(define-public (verify-recipient-attestation (recipient principal) (attestation-id uint))
    (let
        (
            (has-attestation (has-attestation recipient attestation-id))
            (is-valid (unwrap! (is-attestation-valid attestation-id) err-not-found))
        )
        (ok (and has-attestation is-valid))
    )
)