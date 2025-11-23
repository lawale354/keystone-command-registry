;; keystone-command-registry

;; Operation validation error codes
(define-constant ERR_RECORD_MISSING (err u301))
(define-constant ERR_RECORD_DUPLICATE (err u302))
(define-constant ERR_IDENTIFIER_MALFORMED (err u303))
(define-constant ERR_NUMERIC_BOUNDARY (err u304))
(define-constant ERR_UNAUTHORIZED_ACTION (err u305))
(define-constant ERR_COORDINATES_MALFORMED (err u306))
(define-constant ERR_TRANSACTION_BLOCKED (err u307))
(define-constant ERR_PRIVILEGE_INSUFFICIENT (err u308))
(define-constant ERR_AUTHENTICATION_FAILURE (err u309))
(define-constant ERR_PRINCIPAL_MALFORMED (err u310))
(define-constant ERR_MONITOR_DUPLICATE (err u311))
(define-constant ERR_MONITOR_ABSENT (err u312))

;; Protocol administrator principal
(define-constant PROTOCOL_ADMINISTRATOR tx-sender)

;; Sequential record identifier
(define-data-var record-sequence uint u0)

;; Authorization permissions storage
(define-map privilege-ledger
  { record-id: uint, principal-address: principal }
  { 
    permission-active: bool,
    authorized-by: principal,
    authorization-height: uint
  }
)

;; Principal registry storage
(define-map principal-registry
  { record-id: uint }
  {
    title-descriptor: (string-ascii 64),
    principal-owner: principal,
    metric-value: uint,
    height-created: uint,
    coordinate-string: (string-ascii 32),
    descriptor-text: (string-ascii 128),
    classification-array: (list 10 (string-ascii 32))
  }
)

;; Observation registry storage
(define-map observation-registry
  { observer-principal: principal, observed-record: uint }
  {
    observation-initiated: uint,
    observation-updated: uint
  }
)

;; Public function establishes privilege assignment
(define-public (establish-privilege-grant (record-id uint) (recipient-principal principal))
  (let
    (
      (registry-entry (unwrap! (map-get? principal-registry { record-id: record-id }) ERR_RECORD_MISSING))
    )
    (asserts! (confirm-record-exists record-id) ERR_RECORD_MISSING)
    (asserts! (confirm-principal-ownership record-id tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq recipient-principal tx-sender)) ERR_AUTHENTICATION_FAILURE)

    (map-set privilege-ledger
      { record-id: record-id, principal-address: recipient-principal }
      { 
        permission-active: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

;; Public function terminates privilege assignment
(define-public (terminate-privilege-grant (record-id uint) (subject-principal principal))
  (let
    (
      (registry-entry (unwrap! (map-get? principal-registry { record-id: record-id }) ERR_RECORD_MISSING))
      (ledger-entry (unwrap! (map-get? privilege-ledger { record-id: record-id, principal-address: subject-principal }) ERR_UNAUTHORIZED_ACTION))
    )
    (asserts! (confirm-record-exists record-id) ERR_RECORD_MISSING)
    (asserts! (confirm-principal-ownership record-id tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq subject-principal tx-sender)) ERR_AUTHENTICATION_FAILURE)

    (map-delete privilege-ledger { record-id: record-id, principal-address: subject-principal })
    (if (confirm-observation-active record-id subject-principal)
      (map-delete observation-registry { observer-principal: subject-principal, observed-record: record-id })
      true
    )
    (ok true)
  )
)

;; Public function initiates observation tracking
(define-public (initiate-observation-tracking (record-id uint))
  (let
    (
      (registry-entry (unwrap! (map-get? principal-registry { record-id: record-id }) ERR_RECORD_MISSING))
    )
    (asserts! (confirm-record-exists record-id) ERR_RECORD_MISSING)
    (asserts! (confirm-authorization-valid record-id tx-sender) ERR_PRIVILEGE_INSUFFICIENT)
    (asserts! (not (confirm-observation-active record-id tx-sender)) ERR_MONITOR_DUPLICATE)

    (map-insert observation-registry
      { observer-principal: tx-sender, observed-record: record-id }
      {
        observation-initiated: block-height,
        observation-updated: block-height
      }
    )
    (ok true)
  )
)

;; Public function validates registry integrity
(define-public (validate-registry-integrity (record-id uint))
  (let
    (
      (registry-entry (unwrap! (map-get? principal-registry { record-id: record-id }) ERR_RECORD_MISSING))
      (owner-ledger (map-get? privilege-ledger { record-id: record-id, principal-address: (get principal-owner registry-entry) }))
    )
    (asserts! (confirm-record-exists record-id) ERR_RECORD_MISSING)
    (asserts! (confirm-principal-ownership record-id tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (is-some owner-ledger) ERR_PRIVILEGE_INSUFFICIENT)
    (asserts! (and (> (len (get title-descriptor registry-entry)) u0) (< (len (get title-descriptor registry-entry)) u65)) ERR_IDENTIFIER_MALFORMED)
    (asserts! (and (> (get metric-value registry-entry) u0) (< (get metric-value registry-entry) u1000000000)) ERR_NUMERIC_BOUNDARY)
    (asserts! (and (> (len (get coordinate-string registry-entry)) u0) (< (len (get coordinate-string registry-entry)) u33)) ERR_COORDINATES_MALFORMED)
    (asserts! (and (> (len (get descriptor-text registry-entry)) u0) (< (len (get descriptor-text registry-entry)) u129)) ERR_IDENTIFIER_MALFORMED)
    (asserts! (verify-classification-array (get classification-array registry-entry)) ERR_IDENTIFIER_MALFORMED)
    (ok true)
  )
)

;; Public function performs cryptographic authentication
(define-public (perform-cryptographic-verification (record-id uint) (cryptographic-token uint) (operation-descriptor (string-ascii 32)))
  (let
    (
      (registry-entry (unwrap! (map-get? principal-registry { record-id: record-id }) ERR_RECORD_MISSING))
      (ledger-entry (unwrap! (map-get? privilege-ledger { record-id: record-id, principal-address: tx-sender }) ERR_PRIVILEGE_INSUFFICIENT))
      (hash-computation (+ record-id block-height (get metric-value registry-entry)))
    )
    (asserts! (confirm-record-exists record-id) ERR_RECORD_MISSING)
    (asserts! (confirm-authorization-valid record-id tx-sender) ERR_PRIVILEGE_INSUFFICIENT)
    (asserts! (> (len operation-descriptor) u0) ERR_IDENTIFIER_MALFORMED)
    (asserts! (< (len operation-descriptor) u33) ERR_IDENTIFIER_MALFORMED)
    (asserts! (> cryptographic-token u0) ERR_AUTHENTICATION_FAILURE)
    (asserts! (is-eq (mod hash-computation u1000) (mod cryptographic-token u1000)) ERR_AUTHENTICATION_FAILURE)

    (map-set privilege-ledger
      { record-id: record-id, principal-address: tx-sender }
      (merge ledger-entry { authorization-height: block-height })
    )
    (ok hash-computation)
  )
)

;; Public function generates activity documentation
(define-public (generate-activity-documentation (record-id uint) (event-classification (string-ascii 32)) (event-narrative (string-ascii 96)))
  (let
    (
      (registry-entry (unwrap! (map-get? principal-registry { record-id: record-id }) ERR_RECORD_MISSING))
    )
    (asserts! (confirm-record-exists record-id) ERR_RECORD_MISSING)
    (asserts! (confirm-authorization-valid record-id tx-sender) ERR_PRIVILEGE_INSUFFICIENT)
    (asserts! (> (len event-classification) u0) ERR_IDENTIFIER_MALFORMED)
    (asserts! (< (len event-classification) u33) ERR_IDENTIFIER_MALFORMED)
    (asserts! (> (len event-narrative) u0) ERR_IDENTIFIER_MALFORMED)
    (asserts! (< (len event-narrative) u97) ERR_IDENTIFIER_MALFORMED)

    (map-set privilege-ledger
      { record-id: record-id, principal-address: tx-sender }
      { 
        permission-active: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok block-height)
  )
)


;; Helper validates single classification entry
(define-private (verify-classification-entry (entry-string (string-ascii 32)))
  (and 
    (> (len entry-string) u0)
    (< (len entry-string) u33)
  )
)

;; Helper validates classification array structure
(define-private (verify-classification-array (entry-array (list 10 (string-ascii 32))))
  (and
    (> (len entry-array) u0)
    (<= (len entry-array) u10)
    (is-eq (len (filter verify-classification-entry entry-array)) (len entry-array))
  )
)

;; Helper confirms record existence
(define-private (confirm-record-exists (record-id uint))
  (is-some (map-get? principal-registry { record-id: record-id }))
)

;; Helper validates principal format
(define-private (verify-principal-structure (principal-input principal))
  (not (is-eq principal-input 'ST000000000000000000002AMW42H))
)

;; Helper verifies principal ownership
(define-private (confirm-principal-ownership (record-id uint) (principal-candidate principal))
  (match (map-get? principal-registry { record-id: record-id })
    registry-entry (is-eq (get principal-owner registry-entry) principal-candidate)
    false
  )
)

;; Helper confirms observation status
(define-private (confirm-observation-active (record-id uint) (observer-principal principal))
  (is-some (map-get? observation-registry { observer-principal: observer-principal, observed-record: record-id }))
)

;; Helper verifies authorization status
(define-private (confirm-authorization-valid (record-id uint) (principal-address principal))
  (match (map-get? privilege-ledger { record-id: record-id, principal-address: principal-address })
    ledger-entry (get permission-active ledger-entry)
    false
  )
)

;; Read-only authorization verification
(define-read-only (verify-privilege-status (record-id uint) (principal-address principal))
  (ok (confirm-authorization-valid record-id principal-address))
)

;; Public function establishes new registry entry
(define-public (establish-registry-record (title-input (string-ascii 64)) (metric-input uint) (coordinate-input (string-ascii 32)) 
                                    (descriptor-input (string-ascii 128)) (classification-input (list 10 (string-ascii 32))))
  (let
    (
      (next-record-id (+ (var-get record-sequence) u1))
    )
    (asserts! (> (len title-input) u0) ERR_IDENTIFIER_MALFORMED)
    (asserts! (< (len title-input) u65) ERR_IDENTIFIER_MALFORMED)
    (asserts! (> metric-input u0) ERR_NUMERIC_BOUNDARY)
    (asserts! (< metric-input u1000000000) ERR_NUMERIC_BOUNDARY)
    (asserts! (> (len coordinate-input) u0) ERR_COORDINATES_MALFORMED)
    (asserts! (< (len coordinate-input) u33) ERR_COORDINATES_MALFORMED)
    (asserts! (> (len descriptor-input) u0) ERR_IDENTIFIER_MALFORMED)
    (asserts! (< (len descriptor-input) u129) ERR_IDENTIFIER_MALFORMED)
    (asserts! (verify-classification-array classification-input) ERR_IDENTIFIER_MALFORMED)

    (map-insert principal-registry
      { record-id: next-record-id }
      {
        title-descriptor: title-input,
        principal-owner: tx-sender,
        metric-value: metric-input,
        height-created: block-height,
        coordinate-string: coordinate-input,
        descriptor-text: descriptor-input,
        classification-array: classification-input
      }
    )
    (map-insert privilege-ledger
      { record-id: next-record-id, principal-address: tx-sender }
      { 
        permission-active: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (var-set record-sequence next-record-id)
    (ok next-record-id)
  )
)

;; Public function modifies registry attributes
(define-public (modify-registry-attributes (record-id uint) (title-update (string-ascii 64)) (metric-update uint) 
                                     (coordinate-update (string-ascii 32)) (descriptor-update (string-ascii 128)) 
                                     (classification-update (list 10 (string-ascii 32))))
  (let
    (
      (registry-entry (unwrap! (map-get? principal-registry { record-id: record-id }) ERR_RECORD_MISSING))
    )
    (asserts! (confirm-record-exists record-id) ERR_RECORD_MISSING)
    (asserts! (is-eq (get principal-owner registry-entry) tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (> (len title-update) u0) ERR_IDENTIFIER_MALFORMED)
    (asserts! (< (len title-update) u65) ERR_IDENTIFIER_MALFORMED)
    (asserts! (> metric-update u0) ERR_NUMERIC_BOUNDARY)
    (asserts! (< metric-update u1000000000) ERR_NUMERIC_BOUNDARY)
    (asserts! (> (len coordinate-update) u0) ERR_COORDINATES_MALFORMED)
    (asserts! (< (len coordinate-update) u33) ERR_COORDINATES_MALFORMED)
    (asserts! (> (len descriptor-update) u0) ERR_IDENTIFIER_MALFORMED)
    (asserts! (< (len descriptor-update) u129) ERR_IDENTIFIER_MALFORMED)
    (asserts! (verify-classification-array classification-update) ERR_IDENTIFIER_MALFORMED)

    (map-set principal-registry
      { record-id: record-id }
      (merge registry-entry { 
        title-descriptor: title-update, 
        metric-value: metric-update, 
        coordinate-string: coordinate-update, 
        descriptor-text: descriptor-update, 
        classification-array: classification-update 
      })
    )
    (ok true)
  )
)

;; Public function transfers principal ownership
(define-public (transfer-principal-ownership (record-id uint) (successor-principal principal))
  (let
    (
      (registry-entry (unwrap! (map-get? principal-registry { record-id: record-id }) ERR_RECORD_MISSING))
    )
    (asserts! (confirm-record-exists record-id) ERR_RECORD_MISSING)
    (asserts! (confirm-principal-ownership record-id tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq successor-principal tx-sender)) ERR_AUTHENTICATION_FAILURE)
    (asserts! (verify-principal-structure successor-principal) ERR_PRINCIPAL_MALFORMED)

    (map-set principal-registry
      { record-id: record-id }
      (merge registry-entry { principal-owner: successor-principal })
    )
    (map-set privilege-ledger
      { record-id: record-id, principal-address: successor-principal }
      {
        permission-active: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

;; Public function executes administrative override
(define-public (execute-administrative-override (record-id uint) (replacement-principal principal) (rationale-documentation (string-ascii 64)))
  (let
    (
      (registry-entry (unwrap! (map-get? principal-registry { record-id: record-id }) ERR_RECORD_MISSING))
    )
    (asserts! (is-eq tx-sender PROTOCOL_ADMINISTRATOR) ERR_UNAUTHORIZED_ACTION)
    (asserts! (confirm-record-exists record-id) ERR_RECORD_MISSING)
    (asserts! (verify-principal-structure replacement-principal) ERR_PRINCIPAL_MALFORMED)
    (asserts! (> (len rationale-documentation) u0) ERR_IDENTIFIER_MALFORMED)
    (asserts! (< (len rationale-documentation) u65) ERR_IDENTIFIER_MALFORMED)
    (asserts! (not (is-eq replacement-principal (get principal-owner registry-entry))) ERR_AUTHENTICATION_FAILURE)

    (map-set principal-registry
      { record-id: record-id }
      (merge registry-entry { principal-owner: replacement-principal })
    )
    (map-set privilege-ledger
      { record-id: record-id, principal-address: replacement-principal }
      {
        permission-active: true,
        authorized-by: PROTOCOL_ADMINISTRATOR,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

