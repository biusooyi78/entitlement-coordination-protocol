;; entitlement-coordination-system

;; Error code definitions
(define-constant ERR_ITEM_MISSING (err u401))
(define-constant ERR_ALREADY_EXISTS (err u402))
(define-constant ERR_INVALID_TEXT (err u403))
(define-constant ERR_INVALID_VALUE (err u404))
(define-constant ERR_NOT_AUTHORIZED (err u405))
(define-constant ERR_INVALID_LOCATION (err u406))
(define-constant ERR_ACCESS_DENIED (err u407))
(define-constant ERR_NO_PERMISSION (err u408))
(define-constant ERR_INVALID_VERIFICATION (err u409))
(define-constant ERR_INVALID_ADDRESS (err u410))
(define-constant ERR_MONITOR_EXISTS (err u411))
(define-constant ERR_MONITOR_MISSING (err u412))

;; Counter for sequential item identifiers
(define-data-var item-counter uint u0)

;; Main storage for item records
(define-map item-storage
  { item-id: uint }
  {
    label: (string-ascii 64),
    owner: principal,
    value-amount: uint,
    created-at: uint,
    location-code: (string-ascii 32),
    metadata: (string-ascii 128),
    tag-list: (list 10 (string-ascii 32))
  }
)


;; Primary authority address
(define-constant PRIMARY_AUTHORITY tx-sender)

;; Permission management storage
(define-map permission-store
  { item-id: uint, user-address: principal }
  { 
    is-allowed: bool,
    granted-by: principal,
    granted-at: uint
  }
)

;; Monitoring activity storage
(define-map monitor-store
  { watcher-address: principal, item-id: uint }
  {
    started-at: uint,
    last-update: uint
  }
)

;; Transfer ownership to different address
(define-public (transfer-ownership (item-id uint) (new-owner principal))
  (let
    (
      (item-data (unwrap! (map-get? item-storage { item-id: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (item-found? item-id) ERR_ITEM_MISSING)
    (asserts! (owns-item? item-id tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq new-owner tx-sender)) ERR_INVALID_VERIFICATION)
    (asserts! (validate-address? new-owner) ERR_INVALID_ADDRESS)

    (map-set item-storage
      { item-id: item-id }
      (merge item-data { owner: new-owner })
    )

    (map-set permission-store
      { item-id: item-id, user-address: new-owner }
      {
        is-allowed: true,
        granted-by: tx-sender,
        granted-at: block-height
      }
    )
    (ok true)
  )
)

;; Remove permission from address
(define-public (remove-permission (item-id uint) (user-address principal))
  (let
    (
      (item-data (unwrap! (map-get? item-storage { item-id: item-id }) ERR_ITEM_MISSING))
      (perm-data (unwrap! (map-get? permission-store { item-id: item-id, user-address: user-address }) ERR_NOT_AUTHORIZED))
    )
    (asserts! (item-found? item-id) ERR_ITEM_MISSING)
    (asserts! (owns-item? item-id tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq user-address tx-sender)) ERR_INVALID_VERIFICATION)

    (map-delete permission-store { item-id: item-id, user-address: user-address })
    (if (is-monitored? item-id user-address)
      (map-delete monitor-store { watcher-address: user-address, item-id: item-id })
      true
    )
    (ok true)
  )
)

;; Perform verification check
(define-public (verify-operation (item-id uint) (code uint) (operation-label (string-ascii 32)))
  (let
    (
      (item-data (unwrap! (map-get? item-storage { item-id: item-id }) ERR_ITEM_MISSING))
      (perm-data (unwrap! (map-get? permission-store { item-id: item-id, user-address: tx-sender }) ERR_NO_PERMISSION))
      (hash-result (+ item-id block-height (get value-amount item-data)))
    )
    (asserts! (item-found? item-id) ERR_ITEM_MISSING)
    (asserts! (has-permission? item-id tx-sender) ERR_NO_PERMISSION)
    (asserts! (> (len operation-label) u0) ERR_INVALID_TEXT)
    (asserts! (< (len operation-label) u33) ERR_INVALID_TEXT)
    (asserts! (> code u0) ERR_INVALID_VERIFICATION)

    (asserts! (is-eq (mod hash-result u1000) (mod code u1000)) ERR_INVALID_VERIFICATION)

    (map-set permission-store
      { item-id: item-id, user-address: tx-sender }
      (merge perm-data { granted-at: block-height })
    )

    (ok hash-result)
  )
)

;; Create audit log entry
(define-public (create-log-entry (item-id uint) (log-category (string-ascii 32)) (log-notes (string-ascii 96)))
  (let
    (
      (item-data (unwrap! (map-get? item-storage { item-id: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (item-found? item-id) ERR_ITEM_MISSING)
    (asserts! (has-permission? item-id tx-sender) ERR_NO_PERMISSION)
    (asserts! (> (len log-category) u0) ERR_INVALID_TEXT)
    (asserts! (< (len log-category) u33) ERR_INVALID_TEXT)
    (asserts! (> (len log-notes) u0) ERR_INVALID_TEXT)
    (asserts! (< (len log-notes) u97) ERR_INVALID_TEXT)

    (map-set permission-store
      { item-id: item-id, user-address: tx-sender }
      { 
        is-allowed: true,
        granted-by: tx-sender,
        granted-at: block-height
      }
    )

    (ok block-height)
  )
)

;; Validate item data integrity
(define-public (validate-integrity (item-id uint))
  (let
    (
      (item-data (unwrap! (map-get? item-storage { item-id: item-id }) ERR_ITEM_MISSING))
      (owner-perm (map-get? permission-store { item-id: item-id, user-address: (get owner item-data) }))
    )
    (asserts! (item-found? item-id) ERR_ITEM_MISSING)
    (asserts! (owns-item? item-id tx-sender) ERR_NOT_AUTHORIZED)

    (asserts! (is-some owner-perm) ERR_NO_PERMISSION)
    (asserts! (and (> (len (get label item-data)) u0) (< (len (get label item-data)) u65)) ERR_INVALID_TEXT)
    (asserts! (and (> (get value-amount item-data) u0) (< (get value-amount item-data) u1000000000)) ERR_INVALID_VALUE)
    (asserts! (and (> (len (get location-code item-data)) u0) (< (len (get location-code item-data)) u33)) ERR_INVALID_LOCATION)
    (asserts! (and (> (len (get metadata item-data)) u0) (< (len (get metadata item-data)) u129)) ERR_INVALID_TEXT)
    (asserts! (check-tag-list (get tag-list item-data)) ERR_INVALID_TEXT)

    (ok true)
  )
)

;; Authority override transfer function
(define-public (authority-override (item-id uint) (target-owner principal) (reason (string-ascii 64)))
  (let
    (
      (item-data (unwrap! (map-get? item-storage { item-id: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (is-eq tx-sender PRIMARY_AUTHORITY) ERR_NOT_AUTHORIZED)
    (asserts! (item-found? item-id) ERR_ITEM_MISSING)
    (asserts! (validate-address? target-owner) ERR_INVALID_ADDRESS)
    (asserts! (> (len reason) u0) ERR_INVALID_TEXT)
    (asserts! (< (len reason) u65) ERR_INVALID_TEXT)
    (asserts! (not (is-eq target-owner (get owner item-data))) ERR_INVALID_VERIFICATION)

    (map-set item-storage
      { item-id: item-id }
      (merge item-data { owner: target-owner })
    )

    (map-set permission-store
      { item-id: item-id, user-address: target-owner }
      {
        is-allowed: true,
        granted-by: PRIMARY_AUTHORITY,
        granted-at: block-height
      }
    )
    (ok true)
  )
)


;; Read value from item record
(define-private (get-item-value (item-id uint))
  (default-to u0 
    (get value-amount 
      (map-get? item-storage { item-id: item-id })
    )
  )
)

;; Validate individual tag format
(define-private (check-tag-format (single-tag (string-ascii 32)))
  (and 
    (> (len single-tag) u0)
    (< (len single-tag) u33)
  )
)

;; Validate entire tag list structure
(define-private (check-tag-list (tag-collection (list 10 (string-ascii 32))))
  (and
    (> (len tag-collection) u0)
    (<= (len tag-collection) u10)
    (is-eq (len (filter check-tag-format tag-collection)) (len tag-collection))
  )
)

;; Check if address is valid principal
(define-private (validate-address? (user-address principal))
  (not (is-eq user-address 'ST000000000000000000002AMW42H))
)

;; Verify item exists in storage
(define-private (item-found? (item-id uint))
  (is-some (map-get? item-storage { item-id: item-id }))
)

;; Check if address owns item
(define-private (owns-item? (item-id uint) (user-address principal))
  (match (map-get? item-storage { item-id: item-id })
    item-data (is-eq (get owner item-data) user-address)
    false
  )
)

;; Check if address has permission
(define-private (has-permission? (item-id uint) (user-address principal))
  (match (map-get? permission-store { item-id: item-id, user-address: user-address })
    perm-data (get is-allowed perm-data)
    false
  )
)

;; Check if item is being monitored
(define-private (is-monitored? (item-id uint) (watcher principal))
  (is-some (map-get? monitor-store { watcher-address: watcher, item-id: item-id }))
)

;; Public function to verify permission
(define-read-only (check-permission (item-id uint) (user-address principal))
  (ok (has-permission? item-id user-address))
)

;; Create new item record
(define-public (create-item (label (string-ascii 64)) (value uint) (location (string-ascii 32)) 
                            (metadata (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (next-id (+ (var-get item-counter) u1))
    )
    (asserts! (> (len label) u0) ERR_INVALID_TEXT)
    (asserts! (< (len label) u65) ERR_INVALID_TEXT)
    (asserts! (> value u0) ERR_INVALID_VALUE)
    (asserts! (< value u1000000000) ERR_INVALID_VALUE)
    (asserts! (> (len location) u0) ERR_INVALID_LOCATION)
    (asserts! (< (len location) u33) ERR_INVALID_LOCATION)
    (asserts! (> (len metadata) u0) ERR_INVALID_TEXT)
    (asserts! (< (len metadata) u129) ERR_INVALID_TEXT)
    (asserts! (check-tag-list tags) ERR_INVALID_TEXT)

    (map-insert item-storage
      { item-id: next-id }
      {
        label: label,
        owner: tx-sender,
        value-amount: value,
        created-at: block-height,
        location-code: location,
        metadata: metadata,
        tag-list: tags
      }
    )

    (map-insert permission-store
      { item-id: next-id, user-address: tx-sender }
      { 
        is-allowed: true,
        granted-by: tx-sender,
        granted-at: block-height
      }
    )
    (var-set item-counter next-id)
    (ok next-id)
  )
)

;; Update existing item record
(define-public (update-item (item-id uint) (new-label (string-ascii 64)) (new-value uint) 
                            (new-location (string-ascii 32)) (new-metadata (string-ascii 128)) 
                            (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (item-data (unwrap! (map-get? item-storage { item-id: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (item-found? item-id) ERR_ITEM_MISSING)
    (asserts! (is-eq (get owner item-data) tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (> (len new-label) u0) ERR_INVALID_TEXT)
    (asserts! (< (len new-label) u65) ERR_INVALID_TEXT)
    (asserts! (> new-value u0) ERR_INVALID_VALUE)
    (asserts! (< new-value u1000000000) ERR_INVALID_VALUE)
    (asserts! (> (len new-location) u0) ERR_INVALID_LOCATION)
    (asserts! (< (len new-location) u33) ERR_INVALID_LOCATION)
    (asserts! (> (len new-metadata) u0) ERR_INVALID_TEXT)
    (asserts! (< (len new-metadata) u129) ERR_INVALID_TEXT)
    (asserts! (check-tag-list new-tags) ERR_INVALID_TEXT)

    (map-set item-storage
      { item-id: item-id }
      (merge item-data { 
        label: new-label, 
        value-amount: new-value, 
        location-code: new-location, 
        metadata: new-metadata, 
        tag-list: new-tags 
      })
    )
    (ok true)
  )
)


