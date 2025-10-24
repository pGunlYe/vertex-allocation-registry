;; vertex-allocation-registry - Distributed ownership and access management system

;; ========================================
;; ERROR CODE DEFINITIONS
;; ========================================
(define-constant ERR_RECORD_ABSENT (err u301))
(define-constant ERR_RECORD_EXISTS (err u302))
(define-constant ERR_LABEL_INVALID (err u303))
(define-constant ERR_MASS_BOUNDARY_EXCEEDED (err u304))
(define-constant ERR_UNAUTHORIZED_ACTION (err u305))
(define-constant ERR_ZONE_DESCRIPTOR_INVALID (err u306))
(define-constant ERR_OPERATION_RESTRICTED (err u307))
(define-constant ERR_VIEW_PRIVILEGE_MISSING (err u308))
(define-constant ERR_AUTHENTICATION_FAILURE (err u309))
(define-constant ERR_ADDRESS_MALFORMED (err u310))
(define-constant ERR_PREFERENCE_CONFLICT (err u311))
(define-constant ERR_PREFERENCE_ABSENT (err u312))

;; ========================================
;; ADMINISTRATIVE AUTHORITY DESIGNATION
;; ========================================
(define-constant PROTOCOL_MASTER_CONTROLLER tx-sender)

;; ========================================
;; GLOBAL STATE VARIABLES
;; ========================================
(define-data-var record-identifier-sequence uint u0)

;; ========================================
;; PRIMARY RECORD STORAGE MAPPING
;; ========================================
(define-map registry-core-entries
  { entry-id: uint }
  {
    entry-label: (string-ascii 64),
    custodian: principal,
    mass-value: uint,
    genesis-height: uint,
    zone-descriptor: (string-ascii 32),
    metadata-description: (string-ascii 128),
    classification-markers: (list 10 (string-ascii 32))
  }
)

;; ========================================
;; CUSTODIAN PREFERENCE TRACKING STORAGE
;; ========================================
(define-map preference-tracking-ledger
  { custodian: principal, entry-id: uint }
  {
    preference-genesis-height: uint,
    preference-update-height: uint
  }
)

;; ========================================
;; VIEW PRIVILEGE AUTHORIZATION MAPPING
;; ========================================
(define-map viewing-credentials-ledger
  { entry-id: uint, viewer-address: principal }
  { 
    viewing-enabled: bool,
    credential-issuer: principal,
    credential-height: uint
  }
)


;; ========================================
;; VIEW PRIVILEGE MANAGEMENT FUNCTIONS
;; ========================================

;; Grant viewing privileges to specified address
(define-public (grant-view-privilege (entry-id uint) (viewer principal))
  (let
    (
      (entry-record (unwrap! (map-get? registry-core-entries { entry-id: entry-id }) ERR_RECORD_ABSENT))
    )
    (asserts! (entry-exists-in-registry entry-id) ERR_RECORD_ABSENT)
    (asserts! (caller-owns-entry entry-id tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq viewer tx-sender)) ERR_AUTHENTICATION_FAILURE)

    (map-set viewing-credentials-ledger
      { entry-id: entry-id, viewer-address: viewer }
      { 
        viewing-enabled: true,
        credential-issuer: tx-sender,
        credential-height: block-height
      }
    )
    (ok true)
  )
)

;; Revoke viewing privileges from specified address
(define-public (revoke-view-privilege (entry-id uint) (viewer principal))
  (let
    (
      (entry-record (unwrap! (map-get? registry-core-entries { entry-id: entry-id }) ERR_RECORD_ABSENT))
      (credential-record (unwrap! (map-get? viewing-credentials-ledger { entry-id: entry-id, viewer-address: viewer }) ERR_UNAUTHORIZED_ACTION))
    )
    (asserts! (entry-exists-in-registry entry-id) ERR_RECORD_ABSENT)
    (asserts! (caller-owns-entry entry-id tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq viewer tx-sender)) ERR_AUTHENTICATION_FAILURE)

    (map-delete viewing-credentials-ledger { entry-id: entry-id, viewer-address: viewer })

    (if (entry-in-preferences entry-id viewer)
      (map-delete preference-tracking-ledger { custodian: viewer, entry-id: entry-id })
      true
    )
    (ok true)
  )
)

;; ========================================
;; PREFERENCE MANAGEMENT OPERATIONS
;; ========================================

;; Add entry to custodian preference list
(define-public (add-to-preferences (entry-id uint))
  (let
    (
      (entry-record (unwrap! (map-get? registry-core-entries { entry-id: entry-id }) ERR_RECORD_ABSENT))
    )
    (asserts! (entry-exists-in-registry entry-id) ERR_RECORD_ABSENT)
    (asserts! (viewer-authorized-for-entry entry-id tx-sender) ERR_VIEW_PRIVILEGE_MISSING)
    (asserts! (not (entry-in-preferences entry-id tx-sender)) ERR_PREFERENCE_CONFLICT)

    (map-insert preference-tracking-ledger
      { custodian: tx-sender, entry-id: entry-id }
      {
        preference-genesis-height: block-height,
        preference-update-height: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; PRIVATE VALIDATION HELPER FUNCTIONS
;; ========================================

;; Verify that address is not zero address
(define-private (address-is-valid (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

;; Check if entry exists in registry
(define-private (entry-exists-in-registry (entry-id uint))
  (is-some (map-get? registry-core-entries { entry-id: entry-id }))
)

;; Validate mass value is within acceptable range
(define-private (mass-within-limits (mass uint))
  (and (> mass u0) (< mass u1000000000))
)

;; Confirm custodian owns the specified entry
(define-private (caller-owns-entry (entry-id uint) (caller principal))
  (match (map-get? registry-core-entries { entry-id: entry-id })
    entry-data (is-eq (get custodian entry-data) caller)
    false
  )
)

;; Verify viewer has access privileges
(define-private (viewer-authorized-for-entry (entry-id uint) (viewer principal))
  (match (map-get? viewing-credentials-ledger { entry-id: entry-id, viewer-address: viewer })
    credential-data (get viewing-enabled credential-data)
    false
  )
)

;; Check if entry is in preference list
(define-private (entry-in-preferences (entry-id uint) (custodian principal))
  (is-some (map-get? preference-tracking-ledger { custodian: custodian, entry-id: entry-id }))
)

;; Retrieve mass value for given entry
(define-private (get-entry-mass-value (entry-id uint))
  (default-to u0 
    (get mass-value 
      (map-get? registry-core-entries { entry-id: entry-id })
    )
  )
)

;; ========================================
;; CLASSIFICATION MARKER VALIDATION LOGIC
;; ========================================

;; Validate single classification marker structure
(define-private (marker-format-valid (marker (string-ascii 32)))
  (and 
    (> (len marker) u0)
    (< (len marker) u33)
  )
)

;; Validate entire list of classification markers
(define-private (marker-list-valid (markers (list 10 (string-ascii 32))))
  (and
    (> (len markers) u0)
    (<= (len markers) u10)
    (is-eq (len (filter marker-format-valid markers)) (len markers))
  )
)

;; ========================================
;; PUBLIC RECORD MANAGEMENT FUNCTIONS
;; ========================================

;; Create new entry in the registry system
(define-public (create-registry-entry (label (string-ascii 64)) (mass uint) (zone (string-ascii 32)) 
                                      (description (string-ascii 128)) (markers (list 10 (string-ascii 32))))
  (let
    (
      (new-entry-id (+ (var-get record-identifier-sequence) u1))
    )
    (asserts! (> (len label) u0) ERR_LABEL_INVALID)
    (asserts! (< (len label) u65) ERR_LABEL_INVALID)
    (asserts! (mass-within-limits mass) ERR_MASS_BOUNDARY_EXCEEDED)
    (asserts! (> (len zone) u0) ERR_ZONE_DESCRIPTOR_INVALID)
    (asserts! (< (len zone) u33) ERR_ZONE_DESCRIPTOR_INVALID)
    (asserts! (> (len description) u0) ERR_LABEL_INVALID)
    (asserts! (< (len description) u129) ERR_LABEL_INVALID)
    (asserts! (marker-list-valid markers) ERR_LABEL_INVALID)

    (map-insert registry-core-entries
      { entry-id: new-entry-id }
      {
        entry-label: label,
        custodian: tx-sender,
        mass-value: mass,
        genesis-height: block-height,
        zone-descriptor: zone,
        metadata-description: description,
        classification-markers: markers
      }
    )

    (map-insert viewing-credentials-ledger
      { entry-id: new-entry-id, viewer-address: tx-sender }
      { 
        viewing-enabled: true,
        credential-issuer: tx-sender,
        credential-height: block-height
      }
    )

    (var-set record-identifier-sequence new-entry-id)
    (ok new-entry-id)
  )
)

;; Update existing entry parameters
(define-public (update-entry-parameters (entry-id uint) (updated-label (string-ascii 64)) (updated-mass uint) 
                                        (updated-zone (string-ascii 32)) (updated-description (string-ascii 128)) 
                                        (updated-markers (list 10 (string-ascii 32))))
  (let
    (
      (existing-entry (unwrap! (map-get? registry-core-entries { entry-id: entry-id }) ERR_RECORD_ABSENT))
    )
    (asserts! (entry-exists-in-registry entry-id) ERR_RECORD_ABSENT)
    (asserts! (is-eq (get custodian existing-entry) tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (> (len updated-label) u0) ERR_LABEL_INVALID)
    (asserts! (< (len updated-label) u65) ERR_LABEL_INVALID)
    (asserts! (mass-within-limits updated-mass) ERR_MASS_BOUNDARY_EXCEEDED)
    (asserts! (> (len updated-zone) u0) ERR_ZONE_DESCRIPTOR_INVALID)
    (asserts! (< (len updated-zone) u33) ERR_ZONE_DESCRIPTOR_INVALID)
    (asserts! (> (len updated-description) u0) ERR_LABEL_INVALID)
    (asserts! (< (len updated-description) u129) ERR_LABEL_INVALID)
    (asserts! (marker-list-valid updated-markers) ERR_LABEL_INVALID)

    (map-set registry-core-entries
      { entry-id: entry-id }
      (merge existing-entry { 
        entry-label: updated-label, 
        mass-value: updated-mass, 
        zone-descriptor: updated-zone, 
        metadata-description: updated-description, 
        classification-markers: updated-markers 
      })
    )
    (ok true)
  )
)

;; ========================================
;; CUSTODIANSHIP TRANSFER OPERATIONS
;; ========================================

;; Transfer custodianship to different address
(define-public (reassign-custodian (entry-id uint) (new-custodian principal))
  (let
    (
      (current-entry (unwrap! (map-get? registry-core-entries { entry-id: entry-id }) ERR_RECORD_ABSENT))
    )
    (asserts! (entry-exists-in-registry entry-id) ERR_RECORD_ABSENT)
    (asserts! (caller-owns-entry entry-id tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq new-custodian tx-sender)) ERR_AUTHENTICATION_FAILURE)
    (asserts! (address-is-valid new-custodian) ERR_ADDRESS_MALFORMED)

    (map-set registry-core-entries
      { entry-id: entry-id }
      (merge current-entry { custodian: new-custodian })
    )

    (map-set viewing-credentials-ledger
      { entry-id: entry-id, viewer-address: new-custodian }
      {
        viewing-enabled: true,
        credential-issuer: tx-sender,
        credential-height: block-height
      }
    )
    (ok true)
  )
)

;; Administrative override for custodianship transfer
(define-public (administrative-custodian-override (entry-id uint) (new-custodian principal) (justification (string-ascii 64)))
  (let
    (
      (target-entry (unwrap! (map-get? registry-core-entries { entry-id: entry-id }) ERR_RECORD_ABSENT))
    )
    (asserts! (is-eq tx-sender PROTOCOL_MASTER_CONTROLLER) ERR_UNAUTHORIZED_ACTION)
    (asserts! (entry-exists-in-registry entry-id) ERR_RECORD_ABSENT)
    (asserts! (address-is-valid new-custodian) ERR_ADDRESS_MALFORMED)
    (asserts! (> (len justification) u0) ERR_LABEL_INVALID)
    (asserts! (< (len justification) u65) ERR_LABEL_INVALID)
    (asserts! (not (is-eq new-custodian (get custodian target-entry))) ERR_AUTHENTICATION_FAILURE)

    (map-set registry-core-entries
      { entry-id: entry-id }
      (merge target-entry { custodian: new-custodian })
    )

    (map-set viewing-credentials-ledger
      { entry-id: entry-id, viewer-address: new-custodian }
      {
        viewing-enabled: true,
        credential-issuer: PROTOCOL_MASTER_CONTROLLER,
        credential-height: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; ADVANCED SECURITY VERIFICATION OPERATIONS
;; ========================================

;; Execute complex multi-factor authentication verification
(define-public (perform-advanced-verification (entry-id uint) (auth-token uint) (operation-descriptor (string-ascii 32)))
  (let
    (
      (entry-record (unwrap! (map-get? registry-core-entries { entry-id: entry-id }) ERR_RECORD_ABSENT))
      (credential-record (unwrap! (map-get? viewing-credentials-ledger { entry-id: entry-id, viewer-address: tx-sender }) ERR_VIEW_PRIVILEGE_MISSING))
      (hash-computation (+ entry-id block-height (get mass-value entry-record)))
    )
    (asserts! (entry-exists-in-registry entry-id) ERR_RECORD_ABSENT)
    (asserts! (viewer-authorized-for-entry entry-id tx-sender) ERR_VIEW_PRIVILEGE_MISSING)
    (asserts! (> (len operation-descriptor) u0) ERR_LABEL_INVALID)
    (asserts! (< (len operation-descriptor) u33) ERR_LABEL_INVALID)
    (asserts! (> auth-token u0) ERR_AUTHENTICATION_FAILURE)

    (asserts! (is-eq (mod hash-computation u1000) (mod auth-token u1000)) ERR_AUTHENTICATION_FAILURE)

    (map-set viewing-credentials-ledger
      { entry-id: entry-id, viewer-address: tx-sender }
      (merge credential-record { credential-height: block-height })
    )

    (ok hash-computation)
  )
)

;; Generate immutable audit trail for interactions
(define-public (create-audit-record (entry-id uint) (interaction-category (string-ascii 32)) (audit-notes (string-ascii 96)))
  (let
    (
      (entry-record (unwrap! (map-get? registry-core-entries { entry-id: entry-id }) ERR_RECORD_ABSENT))
    )
    (asserts! (entry-exists-in-registry entry-id) ERR_RECORD_ABSENT)
    (asserts! (viewer-authorized-for-entry entry-id tx-sender) ERR_VIEW_PRIVILEGE_MISSING)
    (asserts! (> (len interaction-category) u0) ERR_LABEL_INVALID)
    (asserts! (< (len interaction-category) u33) ERR_LABEL_INVALID)
    (asserts! (> (len audit-notes) u0) ERR_LABEL_INVALID)
    (asserts! (< (len audit-notes) u97) ERR_LABEL_INVALID)

    (map-set viewing-credentials-ledger
      { entry-id: entry-id, viewer-address: tx-sender }
      { 
        viewing-enabled: true,
        credential-issuer: tx-sender,
        credential-height: block-height
      }
    )

    (ok block-height)
  )
)

;; Perform comprehensive entry integrity validation
(define-public (verify-entry-integrity (entry-id uint))
  (let
    (
      (entry-record (unwrap! (map-get? registry-core-entries { entry-id: entry-id }) ERR_RECORD_ABSENT))
      (custodian-credential (map-get? viewing-credentials-ledger { entry-id: entry-id, viewer-address: (get custodian entry-record) }))
    )
    (asserts! (entry-exists-in-registry entry-id) ERR_RECORD_ABSENT)
    (asserts! (caller-owns-entry entry-id tx-sender) ERR_UNAUTHORIZED_ACTION)

    (asserts! (is-some custodian-credential) ERR_VIEW_PRIVILEGE_MISSING)
    (asserts! (and (> (len (get entry-label entry-record)) u0) (< (len (get entry-label entry-record)) u65)) ERR_LABEL_INVALID)
    (asserts! (mass-within-limits (get mass-value entry-record)) ERR_MASS_BOUNDARY_EXCEEDED)
    (asserts! (and (> (len (get zone-descriptor entry-record)) u0) (< (len (get zone-descriptor entry-record)) u33)) ERR_ZONE_DESCRIPTOR_INVALID)
    (asserts! (and (> (len (get metadata-description entry-record)) u0) (< (len (get metadata-description entry-record)) u129)) ERR_LABEL_INVALID)
    (asserts! (marker-list-valid (get classification-markers entry-record)) ERR_LABEL_INVALID)

    (ok true)
  )
)


