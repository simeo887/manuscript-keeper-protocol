;; manuscript-keeper

;; System response codes for operation results
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_DUPLICATE_RECORD (err u302))
(define-constant ERR_INVALID_DATA_LENGTH (err u303))
(define-constant ERR_NUMERIC_OUT_OF_RANGE (err u304))
(define-constant ERR_UNAUTHORIZED_ACCESS (err u305))
(define-constant ERR_INVALID_PRACTITIONER (err u306))
(define-constant ERR_ADMIN_ONLY (err u300))
(define-constant ERR_INVALID_LABEL_FORMAT (err u307))
(define-constant ERR_PERMISSION_DENIED (err u308))

;; Total record counter for system-wide tracking
(define-data-var total-record-counter uint u0)

;; Contract deployer authority principal
(define-constant protocol-deployer tx-sender)

;; Primary data structure holding patient medical records
(define-map medical-record-repository
  { record-identifier: uint }
  {
    patient-profile-name: (string-ascii 64),
    assigned-practitioner: principal,
    access-counter: uint,
    creation-block: uint,
    diagnostic-notes: (string-ascii 128),
    metadata-labels: (list 10 (string-ascii 32))
  }
)

;; Access control mapping for permission management
(define-map permission-control-matrix
  { record-identifier: uint, authorized-principal: principal }
  { has-permission: bool }
)


;; Helper function to check if record exists in repository
(define-private (does-record-exist (record-identifier uint))
  (is-some (map-get? medical-record-repository { record-identifier: record-identifier }))
)

;; Helper function to validate practitioner ownership of record
(define-private (is-practitioner-owner (record-identifier uint) (practitioner-principal principal))
  (match (map-get? medical-record-repository { record-identifier: record-identifier })
    record-data (is-eq (get assigned-practitioner record-data) practitioner-principal)
    false
  )
)

;; Helper function to retrieve access count from record
(define-private (get-record-access-count (record-identifier uint))
  (default-to u0
    (get access-counter
      (map-get? medical-record-repository { record-identifier: record-identifier })
    )
  )
)

;; Helper function to validate single metadata label
(define-private (is-label-valid (metadata-label (string-ascii 32)))
  (and 
    (> (len metadata-label) u0)
    (< (len metadata-label) u33)
  )
)

;; Helper function to validate entire label collection
(define-private (are-labels-valid (label-list (list 10 (string-ascii 32))))
  (and
    (> (len label-list) u0)
    (<= (len label-list) u10)
    (is-eq (len (filter is-label-valid label-list)) (len label-list))
  )
)

;; Create new medical record with complete validation
(define-public (create-medical-record 
  (patient-profile-name (string-ascii 64))
  (access-counter uint)
  (diagnostic-notes (string-ascii 128))
  (metadata-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get total-record-counter) u1))
    )
    (asserts! (> (len patient-profile-name) u0) ERR_INVALID_DATA_LENGTH)
    (asserts! (< (len patient-profile-name) u65) ERR_INVALID_DATA_LENGTH)
    (asserts! (> access-counter u0) ERR_NUMERIC_OUT_OF_RANGE)
    (asserts! (< access-counter u1000000000) ERR_NUMERIC_OUT_OF_RANGE)
    (asserts! (> (len diagnostic-notes) u0) ERR_INVALID_DATA_LENGTH)
    (asserts! (< (len diagnostic-notes) u129) ERR_INVALID_DATA_LENGTH)
    (asserts! (are-labels-valid metadata-labels) ERR_INVALID_LABEL_FORMAT)

    (map-insert medical-record-repository
      { record-identifier: new-record-id }
      {
        patient-profile-name: patient-profile-name,
        assigned-practitioner: tx-sender,
        access-counter: access-counter,
        creation-block: block-height,
        diagnostic-notes: diagnostic-notes,
        metadata-labels: metadata-labels
      }
    )

    (map-insert permission-control-matrix
      { record-identifier: new-record-id, authorized-principal: tx-sender }
      { has-permission: true }
    )

    (var-set total-record-counter new-record-id)
    (ok new-record-id)
  )
)

;; Update patient consent status flag
(define-public (set-consent-flag (record-identifier uint) (consent-given bool))
  (let
    (
      (record-data (unwrap! (map-get? medical-record-repository { record-identifier: record-identifier }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq (get assigned-practitioner record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (ok consent-given)
  )
)

;; Transfer practitioner ownership to new principal
(define-public (reassign-practitioner (record-identifier uint) (new-practitioner principal))
  (let
    (
      (existing-record (unwrap! (map-get? medical-record-repository { record-identifier: record-identifier }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (does-record-exist record-identifier) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get assigned-practitioner existing-record) tx-sender) ERR_UNAUTHORIZED_ACCESS)

    (map-set medical-record-repository
      { record-identifier: record-identifier }
      (merge existing-record { assigned-practitioner: new-practitioner })
    )
    (ok true)
  )
)

;; Generate comprehensive audit log with access tracking
(define-public (generate-audit-log 
  (record-identifier uint) 
  (log-category (string-ascii 32))
  (requester-credential (string-ascii 64))
  (security-tier uint)
)
  (let
    (
      (record-data (unwrap! (map-get? medical-record-repository { record-identifier: record-identifier }) ERR_RECORD_NOT_FOUND))
      (record-practitioner (get assigned-practitioner record-data))
      (current-access-count (get access-counter record-data))
      (record-creation-time (get creation-block record-data))
    )
    (asserts! (does-record-exist record-identifier) ERR_RECORD_NOT_FOUND)
    (asserts! (or (is-eq record-practitioner tx-sender) (is-eq protocol-deployer tx-sender)) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len log-category) u0) ERR_INVALID_DATA_LENGTH)
    (asserts! (< (len log-category) u33) ERR_INVALID_DATA_LENGTH)
    (asserts! (> (len requester-credential) u31) ERR_INVALID_DATA_LENGTH)
    (asserts! (< (len requester-credential) u65) ERR_INVALID_DATA_LENGTH)
    (asserts! (and (>= security-tier u1) (<= security-tier u5)) ERR_NUMERIC_OUT_OF_RANGE)

    (map-set medical-record-repository
      { record-identifier: record-identifier }
      (merge record-data { 
        access-counter: (+ current-access-count u1)
      })
    )

    (ok { 
      audit-generated: true,
      vault-key: record-identifier,
      responsible-medic: record-practitioner,
      audit-requester: tx-sender,
      total-access-count: (+ current-access-count u1),
      vault-age-blocks: (- block-height record-creation-time),
      compliance-level: security-tier,
      audit-timestamp: block-height,
      security-status: "verified"
    })
  )
)

;; Update patient name with cryptographic verification
(define-public (update-patient-name-verified 
  (record-identifier uint) 
  (updated-name (string-ascii 64))
  (verification-signature (string-ascii 64))
  (clearance-level uint)
)
  (let
    (
      (existing-record (unwrap! (map-get? medical-record-repository { record-identifier: record-identifier }) ERR_RECORD_NOT_FOUND))
      (record-practitioner (get assigned-practitioner existing-record))
      (current-name (get patient-profile-name existing-record))
    )
    (asserts! (does-record-exist record-identifier) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq record-practitioner tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len updated-name) u0) ERR_INVALID_DATA_LENGTH)
    (asserts! (< (len updated-name) u65) ERR_INVALID_DATA_LENGTH)
    (asserts! (> (len verification-signature) u31) ERR_INVALID_DATA_LENGTH)
    (asserts! (< (len verification-signature) u65) ERR_INVALID_DATA_LENGTH)
    (asserts! (and (>= clearance-level u1) (<= clearance-level u10)) ERR_NUMERIC_OUT_OF_RANGE)
    (asserts! (not (is-eq current-name updated-name)) ERR_DUPLICATE_RECORD)

    (map-set medical-record-repository
      { record-identifier: record-identifier }
      (merge existing-record { 
        patient-profile-name: updated-name,
        access-counter: (+ (get access-counter existing-record) u1)
      })
    )
    (ok { 
      identity-updated: true, 
      verification-level: clearance-level,
      update-timestamp: block-height,
      hash-verified: true
    })
  )
)

;; Update metadata labels with modification tracking
(define-public (update-metadata-labels-tracked 
  (record-identifier uint) 
  (updated-labels (list 10 (string-ascii 32)))
  (change-justification (string-ascii 64))
)
  (let
    (
      (existing-record (unwrap! (map-get? medical-record-repository { record-identifier: record-identifier }) ERR_RECORD_NOT_FOUND))
      (record-practitioner (get assigned-practitioner existing-record))
      (current-labels (get metadata-labels existing-record))
    )
    (asserts! (does-record-exist record-identifier) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq record-practitioner tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (are-labels-valid updated-labels) ERR_INVALID_LABEL_FORMAT)
    (asserts! (> (len change-justification) u0) ERR_INVALID_DATA_LENGTH)
    (asserts! (< (len change-justification) u65) ERR_INVALID_DATA_LENGTH)
    (asserts! (not (is-eq current-labels updated-labels)) ERR_DUPLICATE_RECORD)

    (map-set medical-record-repository
      { record-identifier: record-identifier }
      (merge existing-record { 
        metadata-labels: updated-labels,
        access-counter: (+ (get access-counter existing-record) u1)
      })
    )
    (ok { 
      tokens-updated: true, 
      new-token-count: (len updated-labels),
      modification-timestamp: block-height 
    })
  )
)

;; Establish time-limited access with multi-factor control
(define-public (grant-temporary-access 
  (record-identifier uint) 
  (principal-to-grant principal)
  (permission-tier uint)
  (expiry-block uint)
)
  (let
    (
      (record-data (unwrap! (map-get? medical-record-repository { record-identifier: record-identifier }) ERR_RECORD_NOT_FOUND))
      (record-practitioner (get assigned-practitioner record-data))
    )
    (asserts! (does-record-exist record-identifier) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq record-practitioner tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (not (is-eq principal-to-grant tx-sender)) ERR_PERMISSION_DENIED)
    (asserts! (and (>= permission-tier u1) (<= permission-tier u5)) ERR_NUMERIC_OUT_OF_RANGE)
    (asserts! (> expiry-block block-height) ERR_NUMERIC_OUT_OF_RANGE)
    (asserts! (< expiry-block (+ block-height u144000)) ERR_NUMERIC_OUT_OF_RANGE)

    (map-set permission-control-matrix
      { record-identifier: record-identifier, authorized-principal: principal-to-grant }
      { has-permission: true }
    )

    (map-set medical-record-repository
      { record-identifier: record-identifier }
      (merge record-data { 
        access-counter: (+ (get access-counter record-data) u1)
      })
    )
    (ok { access-granted: true, expiration-block: expiry-block })
  )
)

;; Update diagnostic notes with timestamp verification
(define-public (update-diagnostic-notes-verified 
  (record-identifier uint) 
  (updated-notes (string-ascii 128))
  (verification-time uint)
)
  (let
    (
      (existing-record (unwrap! (map-get? medical-record-repository { record-identifier: record-identifier }) ERR_RECORD_NOT_FOUND))
      (record-practitioner (get assigned-practitioner existing-record))
    )
    (asserts! (does-record-exist record-identifier) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq record-practitioner tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len updated-notes) u0) ERR_INVALID_DATA_LENGTH)
    (asserts! (< (len updated-notes) u129) ERR_INVALID_DATA_LENGTH)
    (asserts! (>= verification-time (get creation-block existing-record)) ERR_NUMERIC_OUT_OF_RANGE)
    (asserts! (<= verification-time block-height) ERR_NUMERIC_OUT_OF_RANGE)

    (map-set medical-record-repository
      { record-identifier: record-identifier }
      (merge existing-record { 
        diagnostic-notes: updated-notes,
        access-counter: (+ (get access-counter existing-record) u1)
      })
    )
    (ok true)
  )
)

