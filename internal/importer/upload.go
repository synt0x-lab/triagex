package importer

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/synt0x-lab/triagex/internal/assign"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/importer/db"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
	"github.com/synt0x-lab/triagex/internal/platform/storage"
)

// UploadRequest is the metadata of an upload.
type UploadRequest struct {
	// Product is the product slug or ID.
	Product string
	Format  parser.Format
	// Target optionally names the asset and version; empty fields are inferred from
	// the report when it is processed.
	Target Target
	// CloseMissing is false for partial scans, which mitigate nothing; nil means the
	// default: full scans for API tokens (pipelines), partial scans for people.
	// People need finding.triage on the product for a full scan.
	CloseMissing *bool
	// Codeowners is an optional CODEOWNERS file of the scanned repository,
	// which becomes the file of the scan's assets when the scan is processed.
	Codeowners []byte
}

// Upload is an authorized upload waiting for its file. It holds one of the account's
// concurrent uploads until Store returns or Release is called.
type Upload struct {
	s         *Service
	productID int64
	teamID    int64
	slug      string
	format    parser.Format
	target    Target
	close     bool
	// quota is the product's quota of stored reports (0: none) and used the bytes
	// stored when the upload was prepared; the file may take the rest.
	quota, used int64
	// slot is the account's upload slot (0: none).
	accountID, slot int64
	codeowners      []byte
}

// Release frees the upload's slot; Store does so itself. It may be called more than
// once.
func (u *Upload) Release(ctx context.Context) {
	u.s.releaseSlot(ctx, u.accountID, u.slot)
	u.slot = 0
}

// PrepareUpload validates the metadata of an upload and authorizes the caller
// (scan.import on the product). It is called before the file is read, so that
// unauthorized clients cannot make the server store anything. It also checks the
// quotas: the product's stored reports (QuotaError when the quota is
// reached), its queued scans and the account's concurrent uploads (LimitError). The
// caller must call Store or Release.
func (s *Service) PrepareUpload(ctx context.Context, req UploadRequest) (*Upload, error) {
	if _, ok := s.parsers.Lookup(req.Format); !ok {
		return nil, &ValidationError{Field: "format", Reason: "unsupported format"}
	}
	if req.Codeowners != nil {
		if err := assign.ValidateCodeowners(req.Codeowners); err != nil {
			var ve *assign.ValidationError
			if errors.As(err, &ve) {
				return nil, &ValidationError{Field: ve.Field, Reason: ve.Reason}
			}
			return nil, err
		}
	}
	target, err := normalizeTarget(req.Target)
	if err != nil {
		return nil, err
	}
	product, err := s.findProduct(ctx, strings.TrimSpace(req.Product))
	if err != nil {
		return nil, err
	}
	res := authz.Product(product.TeamID, product.ID)
	if err := s.authorize(ctx, authz.ScanImport, res); err != nil {
		return nil, err
	}
	// People upload partial scans unless they say otherwise, and only those who may
	// triage findings may mitigate them by a full scan: a full scan by hand
	// is the easiest way to make findings disappear.
	p, _ := auth.PrincipalFrom(ctx)
	person := p.TokenID == 0
	closeMissing := !person
	if req.CloseMissing != nil {
		closeMissing = *req.CloseMissing
	}
	if closeMissing && person {
		switch err := s.authz.Authorize(ctx, authz.FindingTriage, res); {
		case errors.Is(err, authz.ErrForbidden):
			return nil, ErrFullScanForbidden
		case err != nil:
			return nil, err
		}
	}
	if err := checkUploadable(product.ArchivedAt.Valid, product.TeamArchivedAt.Valid); err != nil {
		return nil, err
	}
	if target.AssetType != "" {
		if err := s.checkUploadAsset(ctx, product, target); err != nil {
			return nil, err
		}
	}
	// Quotas last: they are only worth counting for an upload that would be accepted.
	quota := effectiveQuota(product.ReportQuota, s.limits.ProductQuota)
	used, err := s.checkProductLimits(ctx, db.New(s.db), product.ID, quota, 0)
	if err != nil {
		return nil, err
	}
	slot, err := s.acquireSlot(ctx, p.UserID)
	if err != nil {
		return nil, err
	}
	return &Upload{
		s: s, productID: product.ID, teamID: product.TeamID, slug: product.Slug,
		format: req.Format, target: target, close: closeMissing,
		quota: quota, used: used, accountID: p.UserID, slot: slot, codeowners: req.Codeowners,
	}, nil
}

// findProduct looks a product up by ID or slug. Slugs may consist of digits only, so
// a number that is not a visible product ID is also tried as a slug.
func (s *Service) findProduct(ctx context.Context, ref string) (db.GetUploadProductByIDRow, error) {
	if ref == "" {
		return db.GetUploadProductByIDRow{}, &ValidationError{Field: "product", Reason: "is required"}
	}
	q := db.New(s.db)
	if id, err := strconv.ParseInt(ref, 10, 64); err == nil && id > 0 {
		row, err := q.GetUploadProductByID(ctx, id)
		if err == nil && s.authz.Authorize(ctx, authz.CatalogView, authz.Product(row.TeamID, row.ID)) == nil {
			return row, nil
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return row, fmt.Errorf("importer: reading product %d: %w", id, err)
		}
	}
	row, err := q.GetUploadProductBySlug(ctx, strings.ToLower(ref))
	if errors.Is(err, sql.ErrNoRows) {
		return db.GetUploadProductByIDRow{}, ErrNotFound
	}
	if err != nil {
		return db.GetUploadProductByIDRow{}, fmt.Errorf("importer: reading product %q: %w", ref, err)
	}
	return db.GetUploadProductByIDRow(row), nil
}

// checkUploadAsset rejects uploads that name an archived asset, or an asset that
// does not exist in a product that does not allow imports to create assets. The
// check is repeated when the scan is processed; failing early gives CI pipelines a
// clear answer instead of a failed scan.
func (s *Service) checkUploadAsset(ctx context.Context, product db.GetUploadProductByIDRow, target Target) error {
	asset, err := db.New(s.db).GetUploadAsset(ctx, db.GetUploadAssetParams{
		ProductID: product.ID, Type: string(target.AssetType), IdentityKey: target.Asset,
	})
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if !product.AutoCreateAssets {
			return &ConflictError{Reason: ReasonAssetNotFound, Field: "asset"}
		}
		return nil
	case err != nil:
		return fmt.Errorf("importer: reading asset: %w", err)
	case asset.ArchivedAt.Valid:
		return &ConflictError{Reason: ReasonArchived, Field: "asset"}
	}
	return nil
}

func checkUploadable(productArchived, teamArchived bool) error {
	switch {
	case teamArchived:
		return &ConflictError{Reason: ReasonParentArchived, Field: "product"}
	case productArchived:
		return &ConflictError{Reason: ReasonArchived, Field: "product"}
	}
	return nil
}

// normalizeTarget validates the optional asset and version of an upload. The asset
// is stored as its normalized identity, which also drops credentials from URLs.
func normalizeTarget(t Target) (Target, error) {
	var out Target
	asset := strings.TrimSpace(t.Asset)
	switch {
	case t.AssetType == "" && asset != "":
		return out, &ValidationError{Field: "asset_type", Reason: "is required when asset is given"}
	case t.AssetType != "" && asset == "":
		return out, &ValidationError{Field: "asset", Reason: "is required when asset_type is given"}
	case t.AssetType != "":
		if !slices.Contains(catalog.AssetTypes, t.AssetType) {
			return out, &ValidationError{Field: "asset_type", Reason: "unknown asset type"}
		}
		key, err := catalog.NormalizeIdentity(t.AssetType, asset)
		if err != nil {
			var ve *catalog.ValidationError
			if errors.As(err, &ve) {
				return out, &ValidationError{Field: "asset", Reason: ve.Reason}
			}
			return out, err
		}
		out.AssetType, out.Asset = t.AssetType, key
	}

	version := strings.TrimSpace(t.Version)
	switch {
	case version == "" && t.VersionKind != "":
		return out, &ValidationError{Field: "version_kind", Reason: "requires version"}
	case version != "":
		name, err := catalog.NormalizeVersionName(version)
		if err != nil {
			var ve *catalog.ValidationError
			if errors.As(err, &ve) {
				return out, &ValidationError{Field: "version", Reason: ve.Reason}
			}
			return out, err
		}
		if t.VersionKind != "" && !slices.Contains(catalog.VersionKinds, t.VersionKind) {
			return out, &ValidationError{Field: "version_kind", Reason: "unknown version kind"}
		}
		if out.AssetType != "" && !out.AssetType.Versioned() && name != catalog.ImplicitVersionName {
			return out, &ValidationError{Field: "version", Reason: "assets of this type have a single implicit version"}
		}
		out.Version, out.VersionKind = name, t.VersionKind
	}
	return out, nil
}

// gzipMagic starts every gzip stream.
var gzipMagic = []byte{0x1f, 0x8b}

// Store streams the file to storage, records the scan with its processing job in one
// transaction and returns the queued scan. Files larger than import.max_upload_size
// fail with ErrTooLarge, files larger than the rest of the product's quota with a
// QuotaError (checked again when the scan is recorded); nothing is kept from failed
// uploads.
func (u *Upload) Store(ctx context.Context, file io.Reader) (Scan, error) {
	defer u.Release(ctx)
	s := u.s
	now := s.now()
	key, err := storage.NewKey("reports", now)
	if err != nil {
		return Scan{}, err
	}
	limit, tooLarge := s.limits.MaxUploadSize, ErrTooLarge
	if room := u.quota - u.used; u.quota > 0 && room < limit {
		limit, tooLarge = room, &QuotaError{Used: u.used, Quota: u.quota}
	}
	br := bufio.NewReaderSize(&limitReader{r: file, remaining: limit, err: tooLarge}, 64*1024)
	head, _ := br.Peek(len(gzipMagic))
	compressed := slices.Equal(head, gzipMagic)
	hash := sha256.New()
	size, err := s.store.Put(ctx, key, io.TeeReader(br, hash))
	if err != nil {
		var qe *QuotaError
		switch {
		case errors.Is(err, ErrTooLarge):
			return Scan{}, ErrTooLarge
		case errors.As(err, &qe):
			return Scan{}, qe
		}
		return Scan{}, fmt.Errorf("importer: storing report: %w", err)
	}
	if size == 0 {
		_ = s.store.Delete(context.WithoutCancel(ctx), key)
		return Scan{}, &ValidationError{Field: "file", Reason: "is empty"}
	}

	var scan Scan
	record := func() error { return u.record(ctx, key, size, hash.Sum(nil), compressed, now, &scan) }
	if s.productLimited(u.quota) {
		err = s.withStorageLock(ctx, u.productID, record)
	} else {
		err = record()
	}
	if err != nil {
		if derr := s.store.Delete(context.WithoutCancel(ctx), key); derr != nil {
			s.log.ErrorContext(ctx, "removing the report of a failed upload failed", "key", key, "error", derr)
		}
		return Scan{}, err
	}
	s.queue.Notify()
	return scan, nil
}

// record records the stored report as a queued scan with its processing job, after
// checking the product again: it may have been archived, moved or deleted, or other
// uploads may have filled its quota or queue meanwhile (the caller holds the
// product's storage lock when it has limits).
func (u *Upload) record(ctx context.Context, key string, size int64, sum []byte, compressed bool, now time.Time, scan *Scan) error {
	s := u.s
	var (
		uploaderID   int64
		uploaderName = "system"
		tokenID      int64
	)
	if p, ok := auth.PrincipalFrom(ctx); ok {
		uploaderID, uploaderName, tokenID = p.UserID, p.Username, p.TokenID
	}
	return database.InTx(ctx, s.db, func(tx *sql.Tx) error {
		q := db.New(tx)
		// The token's name is kept with the scan: tokens can be deleted, and "which
		// pipeline mitigated this" must stay answerable.
		var tokenName string
		if tokenID != 0 {
			name, err := q.GetTokenName(ctx, tokenID)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("importer: reading token %d: %w", tokenID, err)
			}
			tokenName = name
		}
		// The product may have been archived, moved or deleted during the upload.
		product, err := q.LockUploadProduct(ctx, u.productID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("importer: locking product %d: %w", u.productID, err)
		}
		if product.TeamID != u.teamID {
			if err := s.authorize(ctx, authz.ScanImport, authz.Product(product.TeamID, u.productID)); err != nil {
				return err
			}
		}
		if err := checkUploadable(product.ArchivedAt.Valid, product.TeamArchivedAt.Valid); err != nil {
			return err
		}
		// The quota may have changed during the upload, and concurrent uploads may have
		// used it; their scans are committed, as the storage lock was taken before.
		if _, err := s.checkProductLimits(ctx, q, u.productID, effectiveQuota(product.ReportQuota, s.limits.ProductQuota), size); err != nil {
			return err
		}
		id, err := q.InsertScan(ctx, db.InsertScanParams{
			ProductID:            u.productID,
			Format:               string(u.format),
			RequestedAssetType:   string(u.target.AssetType),
			RequestedAsset:       u.target.Asset,
			RequestedVersion:     u.target.Version,
			RequestedVersionKind: string(u.target.VersionKind),
			CloseMissing:         u.close,
			ReportKey:            key,
			ReportSize:           size,
			ReportSha256:         sum,
			ReportCompressed:     compressed,
			UploadedBy:           sql.NullInt64{Int64: uploaderID, Valid: uploaderID != 0},
			UploaderName:         uploaderName,
			TokenID:              sql.NullInt64{Int64: tokenID, Valid: tokenID != 0},
			TokenName:            tokenName,
			UploadedAt:           now,
		})
		if err != nil {
			return fmt.Errorf("importer: recording scan: %w", err)
		}
		if u.codeowners != nil {
			if err := q.InsertScanCodeowners(ctx, db.InsertScanCodeownersParams{ScanID: id, Content: u.codeowners}); err != nil {
				return fmt.Errorf("importer: storing the CODEOWNERS file of scan %d: %w", id, err)
			}
		}
		if _, err := s.queue.Enqueue(ctx, tx, JobProcessScan, processPayload{ScanID: id}, jobs.EnqueueOptions{MaxAttempts: processAttempts}); err != nil {
			return err
		}
		if *scan, err = s.read(ctx, tx, id); err != nil {
			return err
		}
		// Last: the audit record locks the chain head until commit.
		return s.record(ctx, tx, audit.ActionScanUpload, id, map[string]any{
			"product_id": u.productID, "product": u.slug, "format": u.format, "size": size, "compressed": compressed,
			"close_missing": u.close, "codeowners": u.codeowners != nil,
		})
	})
}

// limitReader fails with err once more than remaining bytes were read, so that
// oversized input is rejected rather than silently truncated.
type limitReader struct {
	r         io.Reader
	remaining int64
	err       error
}

func (l *limitReader) Read(p []byte) (int, error) {
	if l.remaining < 0 {
		return 0, l.err
	}
	// Read one byte more than allowed to detect oversized input.
	if int64(len(p)) > l.remaining+1 {
		p = p[:l.remaining+1]
	}
	n, err := l.r.Read(p)
	l.remaining -= int64(n)
	if l.remaining < 0 {
		return n, l.err
	}
	return n, err
}
