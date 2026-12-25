package attachment

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/synt0x-lab/triagex/internal/attachment/db"
	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/auth"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/storage"
)

// uploadPerms are the permissions of the changes that bind files: whoever may
// comment or triage a finding may upload files for it. Binding checks the actual
// change.
var uploadPerms = []authz.Permission{
	authz.FindingComment, authz.FindingTriage, authz.FindingTriageApprove, authz.FindingTriagePropose,
}

// storageLockWait is how long recording a file waits for the product's storage lock
// (as the importer's uploads).
const storageLockWait = 20 * time.Second

// target is what files are attached to: a finding, a draft or an assessment (one of
// the three IDs). Files of findings and drafts count against their product's quota;
// an assessment has no product.
type target struct {
	findingID, draftID, assessmentID int64
	productID, teamID                int64
	quota                            int64
}

// quotaOf is the storage quota of a product: its own, or the instance's.
func (s *Service) quotaOf(own int64) int64 {
	if own > 0 {
		return own
	}
	return s.quota
}

func (t *target) resource() authz.Resource { return authz.Product(t.teamID, t.productID) }

// authorizeTarget reads a finding and checks that the caller sees it (else
// ErrNotFound) and holds one of perms on it (else authz.ErrForbidden).
func (s *Service) authorizeTarget(ctx context.Context, q *db.Queries, findingID int64, perms ...authz.Permission) (target, error) {
	row, err := q.GetFindingTarget(ctx, findingID)
	if errors.Is(err, sql.ErrNoRows) {
		return target{}, ErrNotFound
	}
	if err != nil {
		return target{}, fmt.Errorf("attachment: reading finding %d: %w", findingID, err)
	}
	t := target{findingID: row.ID, productID: row.ProductID, teamID: row.TeamID, quota: s.quotaOf(row.ReportQuota.Int64)}
	if err := s.authorizeAny(ctx, t.resource(), perms...); err != nil {
		return target{}, err
	}
	return t, nil
}

// authorizeAny checks that the caller sees findings of res (else ErrNotFound) and
// holds one of perms (else authz.ErrForbidden); without perms seeing is enough.
func (s *Service) authorizeAny(ctx context.Context, res authz.Resource, perms ...authz.Permission) error {
	err := s.authz.Authorize(ctx, authz.FindingView, res)
	if errors.Is(err, authz.ErrForbidden) {
		return ErrNotFound
	}
	if err != nil || len(perms) == 0 {
		return err
	}
	for _, p := range perms {
		if err := s.authz.Authorize(ctx, p, res); !errors.Is(err, authz.ErrForbidden) {
			return err
		}
	}
	return authz.ErrForbidden
}

// caller returns the authenticated person.
func caller(ctx context.Context) (auth.Principal, error) {
	p, ok := auth.PrincipalFrom(ctx)
	if !ok || p.UserID == 0 {
		return auth.Principal{}, authz.ErrForbidden
	}
	return p, nil
}

// Upload is an authorized upload of a file for a finding, a draft or an assessment,
// waiting for the file.
type Upload struct {
	s      *Service
	p      auth.Principal
	t      target
	limit  int64
	tooBig error
}

// Prepare authorizes an upload for a finding: the caller must be allowed to comment
// on or triage it. Nothing is read yet; the caller may then extend its deadlines and
// pass the file to Store.
func (s *Service) Prepare(ctx context.Context, findingID int64) (*Upload, error) {
	p, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	q := db.New(s.db)
	t, err := s.authorizeTarget(ctx, q, findingID, uploadPerms...)
	if err != nil {
		return nil, err
	}
	return s.prepare(ctx, q, p, t)
}

// PrepareDraft authorizes an upload for a draft that is not published: whoever may
// change the draft (Gate). The file is bound to the draft at once.
func (s *Service) PrepareDraft(ctx context.Context, draftID int64) (*Upload, error) {
	p, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	d, err := s.gateDraft(ctx, s.db, draftID, true)
	if err != nil {
		return nil, err
	}
	return s.prepare(ctx, db.New(s.db), p, target{draftID: draftID, productID: d.ProductID, quota: s.quotaOf(d.ReportQuota)})
}

// PrepareAssessment authorizes an upload for an assessment: whoever may change it
// (Gate). The file is bound to the assessment at once and counts against no quota.
func (s *Service) PrepareAssessment(ctx context.Context, assessmentID int64) (*Upload, error) {
	p, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.gateAssessment(ctx, s.db, assessmentID, true); err != nil {
		return nil, err
	}
	return s.prepare(ctx, db.New(s.db), p, target{assessmentID: assessmentID})
}

func (s *Service) prepare(ctx context.Context, q *db.Queries, p auth.Principal, t target) (*Upload, error) {
	// The quota as it is now bounds the read; it is checked again when the file is
	// recorded, under the product's storage lock.
	u := &Upload{s: s, p: p, t: t, limit: s.maxSize, tooBig: ErrTooLarge}
	if t.productID != 0 && t.quota > 0 {
		used, err := usage(ctx, q, t.productID)
		if err != nil {
			return nil, err
		}
		if used >= t.quota {
			return nil, &QuotaError{Used: used, Quota: t.quota}
		}
		if room := t.quota - used; room < u.limit {
			u.limit, u.tooBig = room, &QuotaError{Used: used, Quota: t.quota}
		}
	}
	return u, nil
}

// Upload stores a file for a finding as a pending attachment of the caller
// (Prepare, then Store).
func (s *Service) Upload(ctx context.Context, findingID int64, name string, file io.Reader) (Attachment, error) {
	u, err := s.Prepare(ctx, findingID)
	if err != nil {
		return Attachment{}, err
	}
	return u.Store(ctx, name, file)
}

// Store stores the file as a pending attachment of the caller. The type is decided by
// the content and the extension of name (detect.go); the file counts against the
// product's storage quota at once.
func (u *Upload) Store(ctx context.Context, name string, file io.Reader) (Attachment, error) {
	s, p, t := u.s, u.p, u.t
	name, err := cleanFileName(name)
	if err != nil {
		return Attachment{}, &ValidationError{Field: "file", Reason: "needs a file name"}
	}
	limit, tooLarge := u.limit, u.tooBig
	br := bufio.NewReaderSize(&limitReader{r: file, remaining: limit, err: tooLarge}, 64*1024)
	head, err := br.Peek(sniffLength)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
		return Attachment{}, uploadError(err)
	}
	if len(head) == 0 {
		return Attachment{}, &ValidationError{Field: "file", Reason: "is empty"}
	}
	typ, err := detect(name, head)
	if err != nil {
		return Attachment{}, &ValidationError{Field: "file", Reason: err.Error()}
	}

	now := s.now()
	key, err := storage.NewKey("attachments", now)
	if err != nil {
		return Attachment{}, err
	}
	hash := sha256.New()
	r := io.TeeReader(br, hash)
	var text *textChecker
	if typ.kind == KindText {
		text = &textChecker{}
		r = io.TeeReader(r, text)
	}
	size, err := s.store.Put(ctx, key, r)
	if err != nil {
		return Attachment{}, uploadError(err)
	}
	stored := true
	defer func() {
		if stored {
			s.deleteFile(ctx, key)
		}
	}()
	if text != nil && !text.valid() {
		return Attachment{}, &ValidationError{Field: "file", Reason: errNotText.Error()}
	}
	var width, height int
	if typ.kind == KindImage {
		if width, height, err = s.imageSize(ctx, key, typ.mediaType); err != nil {
			return Attachment{}, err
		}
	}

	row := db.InsertAttachmentParams{
		FindingID: id(t.findingID), ProductID: id(t.productID), DraftID: id(t.draftID), AssessmentID: id(t.assessmentID),
		// Files of drafts and assessments are bound at once; a finding's wait.
		BoundAt:    sql.NullTime{Time: now, Valid: t.findingID == 0},
		UploadedBy: p.UserID, FileName: name,
		Kind: string(typ.kind), MediaType: typ.mediaType, Size: size, Sha256: hash.Sum(nil),
		ImageWidth:  sql.NullInt32{Int32: int32(width), Valid: typ.kind == KindImage},
		ImageHeight: sql.NullInt32{Int32: int32(height), Valid: typ.kind == KindImage},
		StorageKey:  sql.NullString{String: key, Valid: true}, CreatedAt: now,
	}
	var recorded int64
	if t.productID == 0 {
		recorded, err = s.record(ctx, p, t, &row)
	} else {
		err = database.WithLock(ctx, s.db, storage.QuotaLock(t.productID), storageLockWait, func() error {
			var err error
			recorded, err = s.record(ctx, p, t, &row)
			return err
		})
	}
	if errors.Is(err, database.ErrLockTimeout) {
		return Attachment{}, ErrBusy
	}
	if err != nil {
		return Attachment{}, err
	}
	stored = false
	return s.get(ctx, recorded)
}

func id(v int64) sql.NullInt64 { return sql.NullInt64{Int64: v, Valid: v != 0} }

func usage(ctx context.Context, q *db.Queries, productID int64) (int64, error) {
	used, err := q.GetStorageUsage(ctx, db.GetStorageUsageParams{
		ProductID: productID, ProductIDOfAttachments: id(productID),
	})
	if err != nil {
		return 0, fmt.Errorf("attachment: reading the storage usage of product %d: %w", productID, err)
	}
	return used, nil
}

// record inserts a stored file after checking the authorization and the limits
// again: the finding may have moved, the draft may have been published, and other
// uploads may have used the quota. The caller holds the product's storage lock for
// files of findings and drafts.
func (s *Service) record(ctx context.Context, p auth.Principal, t target, row *db.InsertAttachmentParams) (int64, error) {
	var recorded int64
	// READ COMMITTED: the person's row, the draft's or assessment's row and the
	// storage lock serialize the counts; gap locks would only make uploads of
	// different findings wait for each other.
	err := database.InTxWith(ctx, s.db, database.ReadCommitted, func(tx *sql.Tx) error {
		q := db.New(tx)
		var count int64
		var limit int64
		switch {
		case t.findingID != 0:
			cur, err := s.authorizeTarget(ctx, q, t.findingID, uploadPerms...)
			if err != nil {
				return err
			}
			if cur.productID != t.productID {
				return ErrNotFound // moved to another product while uploading: try again
			}
			if _, err := q.LockUploader(ctx, p.UserID); err != nil {
				return fmt.Errorf("attachment: locking user %d: %w", p.UserID, err)
			}
			if n, err := q.CountPending(ctx, p.UserID); err != nil {
				return fmt.Errorf("attachment: counting pending files: %w", err)
			} else if n >= MaxPendingPerPerson {
				return &ConflictError{Reason: ReasonLimitReached}
			}
			if count, err = q.CountFindingAttachments(ctx, id(t.findingID)); err != nil {
				return fmt.Errorf("attachment: counting the files of finding %d: %w", t.findingID, err)
			}
			limit = MaxPerFinding
		case t.draftID != 0:
			d, err := s.gateDraft(ctx, tx, t.draftID, true)
			if err != nil {
				return err
			}
			if d.ProductID != t.productID {
				return ErrNotFound // moved to another product while uploading: try again
			}
			if count, err = q.CountDraftAttachments(ctx, id(t.draftID)); err != nil {
				return fmt.Errorf("attachment: counting the files of draft %d: %w", t.draftID, err)
			}
			limit = MaxPerDraft
		default:
			if err := s.gateAssessment(ctx, tx, t.assessmentID, true); err != nil {
				return err
			}
			var err error
			if count, err = q.CountAssessmentAttachments(ctx, id(t.assessmentID)); err != nil {
				return fmt.Errorf("attachment: counting the files of assessment %d: %w", t.assessmentID, err)
			}
			limit = MaxPerAssessment
		}
		if count >= limit {
			return &ConflictError{Reason: ReasonLimitReached}
		}
		if t.productID != 0 && t.quota > 0 {
			used, err := usage(ctx, q, t.productID)
			if err != nil {
				return err
			}
			if used+row.Size > t.quota {
				return &QuotaError{Used: used, Quota: t.quota}
			}
		}
		var err error
		if recorded, err = q.InsertAttachment(ctx, *row); err != nil {
			return fmt.Errorf("attachment: recording file: %w", err)
		}
		return s.audit.Record(ctx, tx, audit.Event{
			Action: audit.ActionAttachmentUpload, Outcome: audit.OutcomeSuccess,
			ActorUserID: p.UserID, ActorName: p.Username,
			TargetType: audit.TargetTypeAttachment, TargetID: strconv.FormatInt(recorded, 10),
			Details: ownerDetails(row.FindingID, row.ProductID, row.DraftID, row.AssessmentID, map[string]any{
				"file_name": row.FileName, "kind": row.Kind, "size": row.Size, "sha256": hex.EncodeToString(row.Sha256),
			}),
		})
	})
	return recorded, err
}

// imageSize reads the dimensions of a stored image.
func (s *Service) imageSize(ctx context.Context, key, mediaType string) (int, int, error) {
	f, err := s.store.Open(ctx, key)
	if err != nil {
		return 0, 0, fmt.Errorf("attachment: reading stored image: %w", err)
	}
	defer func() { _ = f.Close() }()
	w, h, err := imageSize(mediaType, f)
	if err != nil {
		return 0, 0, &ValidationError{Field: "file", Reason: err.Error()}
	}
	return w, h, nil
}

// deleteFile removes a stored file that was not recorded, or whose removal is
// committed; the cleanup job retries what fails here for recorded files.
func (s *Service) deleteFile(ctx context.Context, key string) {
	if err := s.store.Delete(context.WithoutCancel(ctx), key); err != nil {
		s.log.ErrorContext(ctx, "deleting an attachment file failed", "key", key, "error", err)
	}
}

// uploadError maps errors of reading the upload.
func uploadError(err error) error {
	var qe *QuotaError
	switch {
	case errors.Is(err, ErrTooLarge):
		return ErrTooLarge
	case errors.As(err, &qe):
		return qe
	}
	return fmt.Errorf("attachment: storing file: %w", err)
}

// limitReader fails with err once more than remaining bytes are read, so that an
// oversized file is refused without reading it to the end.
type limitReader struct {
	r         io.Reader
	remaining int64
	err       error
}

func (l *limitReader) Read(p []byte) (int, error) {
	if l.remaining < 0 {
		return 0, l.err
	}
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
