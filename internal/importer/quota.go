package importer

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/synt0x-lab/triagex/internal/importer/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/storage"
)

// Quotas of uploads: the stored reports and the queued scans of a product,
// and the concurrent uploads of an account.

// Retry-After of refused uploads: a queued scan takes seconds to minutes, an upload
// up to import.upload_timeout; the storage lock is held only while a scan is recorded.
const (
	queueRetryAfter  = 30 * time.Second
	uploadRetryAfter = 10 * time.Second
	busyRetryAfter   = 5 * time.Second
)

// storageLockWait is how long recording a scan waits for the product's storage lock.
const storageLockWait = 20 * time.Second

// effectiveQuota returns the product's quota of stored reports: its override or the
// instance default.
func effectiveQuota(override sql.NullInt64, def int64) int64 {
	if override.Valid && override.Int64 > 0 {
		return override.Int64
	}
	return def
}

// checkProductLimits checks the product's quota of stored reports for an upload of
// size bytes (0: not read yet, which fails only when the quota is reached already)
// and its queue of scans. It returns the bytes used.
func (s *Service) checkProductLimits(ctx context.Context, q *db.Queries, productID, quota, size int64) (int64, error) {
	var used int64
	if quota > 0 {
		var err error
		if used, err = q.GetUploadReportUsage(ctx, db.GetUploadReportUsageParams{
			ProductID: productID, ProductIDOfAttachments: sql.NullInt64{Int64: productID, Valid: true},
		}); err != nil {
			return 0, fmt.Errorf("importer: reading the report usage of product %d: %w", productID, err)
		}
		if used >= quota || used+size > quota {
			return used, &QuotaError{Used: used, Quota: quota}
		}
	}
	if s.limits.MaxQueuedScans > 0 {
		n, err := q.CountQueuedScans(ctx, productID)
		if err != nil {
			return used, fmt.Errorf("importer: counting the queued scans of product %d: %w", productID, err)
		}
		if n >= int64(s.limits.MaxQueuedScans) {
			return used, &LimitError{Reason: ReasonQueueFull, RetryAfter: queueRetryAfter}
		}
	}
	return used, nil
}

// productLimited reports whether recording a scan must check product limits.
func (s *Service) productLimited(quota int64) bool {
	return quota > 0 || s.limits.MaxQueuedScans > 0
}

// withStorageLock runs fn holding the named lock that serializes recording scans of a
// product, so that concurrent uploads cannot all pass the quota and queue checks. A
// named lock rather than the product row: running imports hold shared locks on it
// for minutes (foreign keys of their findings).
func (s *Service) withStorageLock(ctx context.Context, productID int64, fn func() error) error {
	err := database.WithLock(ctx, s.db, storage.QuotaLock(productID), storageLockWait, fn)
	if errors.Is(err, database.ErrLockTimeout) {
		return &LimitError{Reason: ReasonBusy, RetryAfter: busyRetryAfter}
	}
	return err
}

// slotLifetime is how long an upload slot lives when it is not released: the upload
// timeout and a minute for recording the scan.
func (s *Service) slotLifetime() time.Duration {
	timeout := s.limits.UploadTimeout
	if timeout <= 0 {
		timeout = 15 * time.Minute
	}
	return timeout + time.Minute
}

// acquireSlot reserves one of the account's concurrent uploads; 0 means no slot is
// needed (no limit, or no account). Slots are rows, so that every instance counts the
// same uploads; the account's user row serializes them.
func (s *Service) acquireSlot(ctx context.Context, accountID int64) (int64, error) {
	if s.limits.MaxConcurrentUploads <= 0 || accountID == 0 {
		return 0, nil
	}
	var id int64
	// READ COMMITTED: the user row lock serializes; gap locks of the slot index would
	// only make the uploads of different accounts wait for each other.
	err := database.InTxWith(ctx, s.db, database.ReadCommitted, func(tx *sql.Tx) error {
		q := db.New(tx)
		if _, err := q.LockUploadAccount(ctx, accountID); err != nil {
			return fmt.Errorf("importer: locking account %d: %w", accountID, err)
		}
		if _, err := q.DeleteExpiredUploadSlots(ctx, accountID); err != nil {
			return fmt.Errorf("importer: removing expired upload slots: %w", err)
		}
		n, err := q.CountUploadSlots(ctx, accountID)
		if err != nil {
			return fmt.Errorf("importer: counting upload slots: %w", err)
		}
		if n >= int64(s.limits.MaxConcurrentUploads) {
			return &LimitError{Reason: ReasonTooManyUploads, RetryAfter: uploadRetryAfter}
		}
		id, err = q.InsertUploadSlot(ctx, db.InsertUploadSlotParams{
			AccountID: accountID, LifetimeSeconds: int64(s.slotLifetime() / time.Second),
		})
		if err != nil {
			return fmt.Errorf("importer: reserving an upload slot: %w", err)
		}
		return nil
	})
	return id, err
}

// releaseSlot frees an upload slot, also when the request was canceled.
func (s *Service) releaseSlot(ctx context.Context, accountID, id int64) {
	if id == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := db.New(s.db).DeleteUploadSlot(ctx, db.DeleteUploadSlotParams{ID: id, AccountID: accountID}); err != nil {
		// The slot expires on its own (slotLifetime).
		s.log.WarnContext(ctx, "releasing an upload slot failed", "account_id", accountID, "error", err)
	}
}
