package importer

import (
	"bufio"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"time"

	"github.com/synt0x-lab/triagex/internal/assign"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/component"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/db"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/notify/outbox"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/platform/jobs"
	"github.com/synt0x-lab/triagex/internal/platform/storage"
)

// importLockWait bounds how long a scan waits for another import of the same asset;
// the job is retried afterwards.
const importLockWait = 10 * time.Minute

// processPayload is the payload of a JobProcessScan job.
type processPayload struct {
	ScanID int64 `json:"scan_id"`
}

// failure is a processing failure caused by the report or its scan. Its message
// never contains report content.
type failure struct {
	code    string
	message string
}

func (f *failure) Error() string { return f.code + ": " + f.message }

// fail returns a permanent job error that fails the scan with code.
func fail(code, format string, args ...any) error {
	return jobs.Permanent(&failure{code: code, message: fmt.Sprintf(format, args...)})
}

var (
	errTooManyFindings = errors.New("too many findings")
	errReportTooLarge  = errors.New("report too large")
)

// processJob processes a scan:
//
//  1. parse the report and count its findings (no database writes, so invalid
//     reports fail before anything changes);
//  2. resolve the asset and version, creating them if needed, under a named lock
//     per asset identity;
//  3. under a named lock per asset, parse the report again and apply its findings
//     in one transaction, or record the scan as superseded.
//
// Report errors fail the scan at once; other errors are retried by the job queue.
func (s *Service) processJob(ctx context.Context, job jobs.Job) error {
	var p processPayload
	if err := job.Decode(&p); err != nil {
		return err
	}
	q := db.New(s.db)
	row, err := q.GetScanForProcessing(ctx, p.ScanID)
	if errors.Is(err, sql.ErrNoRows) {
		return jobs.Permanent(fmt.Errorf("scan %d does not exist", p.ScanID))
	}
	if err != nil {
		return fmt.Errorf("reading scan %d: %w", p.ScanID, err)
	}
	if status := Status(row.Status); status != StatusQueued && status != StatusProcessing {
		// Already finished: a duplicate delivery of the job.
		return nil
	}
	started := s.now()
	if _, err := q.StartScan(ctx, db.StartScanParams{StartedAt: nullTime(started), ID: row.ID}); err != nil {
		return fmt.Errorf("starting scan %d: %w", row.ID, err)
	}

	counted, err := s.count(ctx, &row)
	if err != nil {
		return err
	}
	pl, err := planTargets(&row, &counted.report, counted.perTarget, s.limits.MaxTargetsPerScan)
	if err != nil {
		return err
	}

	locker, err := database.NewLocker(ctx, s.db)
	if err != nil {
		return err
	}
	defer func() { _ = locker.Close() }()

	for _, sl := range pl.slots {
		sl.resolved, err = s.resolveTarget(ctx, locker, &row, sl.target)
		switch {
		case errors.Is(err, errUnknownTarget):
			sl.unknown = true
		case err != nil:
			return err
		}
	}
	pl.dropUnknown()
	pl.merge()
	// Imports of an asset are serialized; a scan with several assets takes their locks
	// in ID order, so that imports with overlapping assets cannot deadlock.
	for _, id := range pl.assetIDs() {
		if err := locker.Lock(ctx, finding.AssetLock(id), importLockWait); err != nil {
			return err
		}
	}
	status, stats, err := s.apply(ctx, &row, counted, pl)
	if err != nil {
		return err
	}
	attrs := []any{
		"scan_id", row.ID, "format", row.Format, "status", status, "targets", pl.describe(),
		"findings", stats.Findings, "duration", time.Since(started).Round(time.Millisecond),
	}
	if c := stats.Changes; c != nil {
		attrs = append(attrs, "new", c.New, "unchanged", c.Unchanged, "reopened", c.Reopened, "mitigated", c.Mitigated, "held", c.Held)
	}
	s.log.InfoContext(ctx, "scan processed", attrs...)
	return nil
}

// counted is the result of the first pass over a report.
type counted struct {
	report parser.Report
	// tools are the scan scopes: the report's tools and the tools of its findings.
	tools []string
	// perTarget counts the findings per report target (parser.Report.Targets).
	perTarget []int
	// perTargetStats are the counts of each report target, summed for the targets
	// that are imported.
	perTargetStats []Stats
	// components counts the components of an SBOM.
	components int
}

// count parses the report and counts its findings. It also records whether the
// report contains secrets: true at the first secret, so that a scan that
// fails later in the report is still known to contain one, false once the whole
// report was read without a secret. Until then the scan's report counts as sensitive.
func (s *Service) count(ctx context.Context, row *db.GetScanForProcessingRow) (counted, error) {
	var perTarget []Stats
	total := 0
	tools := map[string]bool{}
	secrets := false
	components := 0
	rep, err := s.parse(ctx, row, func(f *parser.Finding) error {
		if f.Kind == parser.KindSecret && !secrets {
			secrets = true
			if err := s.setContainsSecrets(ctx, row.ID, true); err != nil {
				return err
			}
		}
		if total >= s.limits.MaxFindingsPerScan {
			return errTooManyFindings
		}
		total++
		for len(perTarget) <= f.Target {
			perTarget = append(perTarget, newStats())
		}
		perTarget[f.Target].add(f)
		tools[f.Tool] = true
		return nil
	}, func(*parser.Component) error {
		components++
		return nil
	})
	if err != nil {
		return counted{}, err
	}
	if !secrets {
		// HTTP requests and responses in DAST reports carry session cookies and
		// personal data: such reports are as sensitive as reports with secrets.
		if err := s.setContainsSecrets(ctx, row.ID, rep.SkippedSecrets > 0 || rep.HTTPMessages > 0); err != nil {
			return counted{}, err
		}
	}
	for len(perTarget) < len(rep.Targets) {
		perTarget = append(perTarget, newStats())
	}
	for _, t := range rep.Tools {
		tools[t.Name] = true
	}
	names := make([]string, 0, len(tools))
	for t := range tools {
		names = append(names, t)
	}
	slices.Sort(names)
	c := counted{report: rep, tools: names, perTargetStats: perTarget, perTarget: make([]int, len(perTarget)), components: components}
	for i := range perTarget {
		c.perTarget[i] = perTarget[i].Findings
	}
	return c, nil
}

// statsOf sums the counts of the report targets that are imported and finishes the
// stats with what the report says about itself.
func (c *counted) statsOf(pl *plan) Stats {
	stats := newStats()
	for i := range c.perTargetStats {
		if i < len(pl.route) && pl.route[i] < 0 {
			continue
		}
		t := &c.perTargetStats[i]
		stats.Findings += t.Findings
		for level, n := range t.BySeverity {
			stats.BySeverity[level] += n
		}
		for kind, n := range t.ByKind {
			stats.ByKind[kind] += n
		}
	}
	stats.finish(&c.report)
	if pl.otherFindings > 0 {
		stats.Skipped[parser.SkipOtherTarget] += pl.otherFindings
	}
	stats.UnknownTargets = len(pl.unknown)
	for _, t := range pl.unknown[:min(len(pl.unknown), maxUnknownTargetWarnings)] {
		stats.Warnings = append(stats.Warnings, Warning{Code: parser.WarnUnknownTarget, AssetType: t.AssetType, Asset: t.IdentityKey})
	}
	return stats
}

// setContainsSecrets records whether the scan's report contains secrets or other
// sensitive content.
func (s *Service) setContainsSecrets(ctx context.Context, scanID int64, value bool) error {
	if _, err := db.New(s.db).SetScanContainsSecrets(ctx, db.SetScanContainsSecretsParams{ContainsSecrets: sql.NullBool{Bool: value, Valid: true}, ID: scanID}); err != nil {
		return fmt.Errorf("recording secrets of scan %d: %w", scanID, err)
	}
	return nil
}

// errUnknownTarget: the asset of a target that may only be applied to an existing
// asset does not exist or is archived.
var errUnknownTarget = errors.New("the asset of the scan target does not exist or is archived")

// resolveTarget finds or creates the asset and version of the scan. Concurrent
// imports of the same new asset are serialized, so that it is created once. A target
// that may not create its asset fails with errUnknownTarget when it is missing or
// archived.
func (s *Service) resolveTarget(ctx context.Context, locker *database.Locker, row *db.GetScanForProcessingRow, t catalog.ImportTarget) (catalog.ResolvedTarget, error) {
	lock := fmt.Sprintf("import/target/%d/%s/%s", t.ProductID, t.AssetType, t.IdentityKey)
	if err := locker.Lock(ctx, lock, importLockWait); err != nil {
		return catalog.ResolvedTarget{}, err
	}
	defer func() { _ = locker.Unlock(context.WithoutCancel(ctx), lock) }()

	resolved, err := s.catalog.ResolveImportTarget(ctx, t, catalog.Actor{UserID: row.UploadedBy.Int64, Name: row.UploaderName})
	var (
		ce *catalog.ConflictError
		ve *catalog.ValidationError
	)
	switch {
	case err == nil:
		return resolved, nil
	case errors.As(err, &ce):
		switch {
		case t.ExistingOnly && ce.Field == "asset" && (ce.Reason == catalog.ReasonAssetNotFound || ce.Reason == catalog.ReasonArchived):
			// An archived asset is how a team removes a third-party origin.
			return resolved, errUnknownTarget
		case ce.Reason == catalog.ReasonAssetNotFound:
			return resolved, fail(CodeAssetNotFound, "the asset does not exist and the product does not allow imports to create assets")
		case ce.Reason == catalog.ReasonNotVersioned:
			return resolved, fail(CodeNotVersioned, "assets of type %s have a single implicit version", t.AssetType)
		case ce.Reason == catalog.ReasonLimitReached && ce.Field == "asset":
			return resolved, fail(CodeLimitReached, "the product has the most assets allowed (catalog.max_assets_per_product)")
		case ce.Reason == catalog.ReasonLimitReached:
			return resolved, fail(CodeLimitReached, "the asset has the most active versions allowed (catalog.max_active_versions_per_asset); archive old versions")
		case ce.Field == "asset":
			return resolved, fail(CodeAssetArchived, "the asset is archived")
		default:
			return resolved, fail(CodeProductArchived, "the product or its team was archived after the upload")
		}
	case errors.As(err, &ve):
		return resolved, fail(CodeInvalidTarget, "invalid %s of the scan target: %s", ve.Field, ve.Reason)
	default:
		return resolved, fmt.Errorf("resolving the target of scan %d: %w", row.ID, err)
	}
}

// apply parses the report a second time and applies its findings in one transaction
// that also finishes the scan: one finding import per target. A target
// for which a later scan of one of its scopes was applied first is superseded and
// left unchanged; the scan is superseded when all its targets are. It returns the
// final status and stats.
func (s *Service) apply(ctx context.Context, row *db.GetScanForProcessingRow, c counted, pl *plan) (Status, Stats, error) {
	stats := c.statsOf(pl)
	for _, sl := range pl.slots {
		stats.AssetCreated = stats.AssetCreated || sl.resolved.AssetCreated
		stats.VersionCreated = stats.VersionCreated || sl.resolved.VersionCreated
		stats.VersionReactivated = stats.VersionReactivated || sl.resolved.VersionReactivated
	}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", Stats{}, fmt.Errorf("beginning the import of scan %d: %w", row.ID, err)
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit

	q := db.New(tx)
	current, err := q.LockScanForProcessing(ctx, row.ID)
	if err != nil {
		return "", Stats{}, fmt.Errorf("locking scan %d: %w", row.ID, err)
	}
	if Status(current) != StatusProcessing {
		// Another delivery of the job finished the scan meanwhile.
		return Status(current), stats, nil
	}

	// Assignment rules decide the assignees of the findings the scan
	// creates.
	var assigner *assign.Import
	var findingAssigner finding.Assigner
	if s.assigner != nil {
		if assigner, err = s.assigner.ForImport(ctx, tx, assign.ImportScan{
			ScanID: row.ID, ProductID: row.ProductID, UploadedAt: row.UploadedAt,
		}); err != nil {
			return "", Stats{}, err
		}
		findingAssigner = assigner
	}

	// Slots are sorted by version: every scan takes its scope locks in that order.
	imports := make([]*finding.Import, len(pl.slots))
	// The components of an SBOM replace the version's in the scope of its tool,
	// for the slots whose scope was not superseded.
	inventory := parser.Format(row.Format).Inventory() && len(c.report.Tools) > 0
	inventories := make([]*component.Import, len(pl.slots))
	applied := 0
	appliedAssets := make([]int64, 0, len(pl.slots))
	for i, sl := range pl.slots {
		imp, err := s.findings.BeginImport(ctx, tx, finding.ImportParams{
			ScanID: row.ID, UploadedAt: row.UploadedAt, ProductID: row.ProductID,
			AssetID: sl.resolved.AssetID, VersionID: sl.resolved.VersionID,
			Format: parser.Format(row.Format), Tools: c.tools, CloseMissing: row.CloseMissing && !sl.partial,
			Assigner: findingAssigner,
		})
		switch {
		case errors.Is(err, finding.ErrSuperseded):
		case err != nil:
			return "", Stats{}, err
		default:
			imports[i] = imp
			applied++
			appliedAssets = append(appliedAssets, sl.resolved.AssetID)
			if inventory {
				if inventories[i], err = component.BeginImport(tx, component.ImportParams{
					ScanID: row.ID, ProductID: row.ProductID, AssetID: sl.resolved.AssetID, VersionID: sl.resolved.VersionID,
					Format: parser.Format(row.Format), Tool: c.report.Tools[0].Name, Full: row.CloseMissing && !sl.partial,
				}); err != nil {
					return "", Stats{}, err
				}
			}
		}
	}
	// The scan's CODEOWNERS file applies to its own findings already.
	if assigner != nil {
		if err := assigner.Adopt(ctx, appliedAssets); err != nil {
			return "", Stats{}, err
		}
	}
	// A scan whose targets were all unknown and dropped succeeds and changes
	// nothing.
	status := StatusSuperseded
	changes := make([]*finding.Counts, len(pl.slots))
	if applied > 0 || len(pl.slots) == 0 {
		status = StatusSucceeded
	}
	if applied > 0 {
		if _, err := s.parse(ctx, row, func(f *parser.Finding) error {
			at := -1
			if f.Target >= 0 && f.Target < len(pl.route) {
				at = pl.route[f.Target]
			}
			if at < 0 || imports[at] == nil {
				return nil // another target than the one named on upload, or superseded
			}
			return imports[at].Add(ctx, f)
		}, func(cp *parser.Component) error {
			if cp.Target < 0 || cp.Target >= len(pl.route) || pl.route[cp.Target] < 0 {
				return nil
			}
			if inv := inventories[pl.route[cp.Target]]; inv != nil {
				inv.Add(cp)
			}
			return nil
		}); err != nil {
			return "", Stats{}, err
		}
		if inventory {
			if err := addLicenseFindings(ctx, tx, c.report.Tools[0].Name, imports, inventories, &stats); err != nil {
				return "", Stats{}, err
			}
		}
		var total finding.Counts
		for i, imp := range imports {
			if imp == nil {
				continue
			}
			counts, err := imp.Finish(ctx)
			if err != nil {
				return "", Stats{}, err
			}
			changes[i] = &counts
			total.New += counts.New
			total.Unchanged += counts.Unchanged
			total.Reopened += counts.Reopened
			total.Mitigated += counts.Mitigated
			total.Held += counts.Held
			total.Duplicates += counts.Duplicates
			total.Assigned += counts.Assigned
		}
		stats.Changes = &total
		if inventory {
			var sum component.Counts
			for _, inv := range inventories {
				if inv == nil {
					continue
				}
				counts, err := inv.Finish(ctx)
				if err != nil {
					return "", Stats{}, err
				}
				sum.Reported += counts.Reported
				sum.Added += counts.Added
				sum.Removed += counts.Removed
			}
			stats.Components = &sum
		}
	}
	if assigner != nil {
		if sum := assigner.Summary(); !sum.Empty() {
			stats.Assignment = &sum
		}
	}
	if len(pl.slots) == 0 {
		stats.Changes = &finding.Counts{}
	}

	for _, imp := range imports {
		if imp == nil {
			continue
		}
		if err := imp.Settle(ctx); err != nil {
			return "", Stats{}, err
		}
	}

	data, err := json.Marshal(stats)
	if err != nil {
		return "", Stats{}, fmt.Errorf("encoding stats of scan %d: %w", row.ID, err)
	}
	var tool parser.Tool
	if len(c.report.Tools) > 0 {
		tool = c.report.Tools[0]
	}
	var held int
	if stats.Changes != nil {
		held = stats.Changes.Held
	}
	// The scan's own asset and version are its single target; scans with several
	// list them in scan_targets only.
	var assetID, versionID sql.NullInt64
	if len(pl.slots) == 1 {
		assetID = sql.NullInt64{Int64: pl.slots[0].resolved.AssetID, Valid: true}
		versionID = sql.NullInt64{Int64: pl.slots[0].resolved.VersionID, Valid: true}
	}
	if _, err := q.FinishScan(ctx, db.FinishScanParams{
		Status:          string(status),
		AssetID:         assetID,
		VersionID:       versionID,
		ToolName:        truncate(tool.Name, 128),
		ToolVersion:     truncate(tool.Version, 255),
		Stats:           data,
		MitigationsHeld: int32(held),
		HeldStatus:      sql.NullString{String: string(finding.HeldPending), Valid: held > 0},
		FinishedAt:      nullTime(s.now()),
		ID:              row.ID,
	}); err != nil {
		return "", Stats{}, fmt.Errorf("finishing scan %d: %w", row.ID, err)
	}
	for i, sl := range pl.slots {
		targetStatus, changed := TargetSuperseded, []byte(nil)
		if changes[i] != nil {
			targetStatus = TargetApplied
			if changed, err = json.Marshal(changes[i]); err != nil {
				return "", Stats{}, fmt.Errorf("encoding changes of scan %d: %w", row.ID, err)
			}
		}
		if err := q.InsertScanTarget(ctx, db.InsertScanTargetParams{
			ScanID: row.ID, VersionID: sl.resolved.VersionID, AssetID: sl.resolved.AssetID,
			Status: string(targetStatus), Findings: int32(sl.findings), Changes: changed, //nolint:gosec // G115: bounded by import.max_findings_per_scan
			CloseMissing: row.CloseMissing && !sl.partial,
		}); err != nil {
			return "", Stats{}, fmt.Errorf("recording target of scan %d: %w", row.ID, err)
		}
	}
	if held > 0 {
		details := map[string]any{"product_id": row.ProductID, "held": held, "uploaded_by": row.UploaderName}
		if len(pl.slots) == 1 {
			details["asset_id"], details["version_id"] = assetID.Int64, versionID.Int64
		} else {
			details["targets"] = len(pl.slots)
		}
		// The people who confirm held mitigations are notified.
		if err := outbox.Record(ctx, tx, outbox.Event{
			Event: outbox.EventScanHeld, ProductID: row.ProductID, UserID: row.UploadedBy.Int64,
			Details: map[string]any{"scan_id": row.ID, "held": held},
		}, s.now()); err != nil {
			return "", Stats{}, err
		}
		// Last: the audit record locks the chain head until commit.
		if err := s.record(ctx, tx, audit.ActionScanMitigationsHeld, row.ID, details); err != nil {
			return "", Stats{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return "", Stats{}, fmt.Errorf("committing the import of scan %d: %w", row.ID, err)
	}
	return status, stats, nil
}

// parse reads the stored report and passes its findings to emit and the components
// of an SBOM to onComponent.
func (s *Service) parse(ctx context.Context, row *db.GetScanForProcessingRow, emit func(*parser.Finding) error, onComponent func(*parser.Component) error) (parser.Report, error) {
	p, ok := s.parsers.Lookup(parser.Format(row.Format))
	if !ok {
		return parser.Report{}, fail(CodeUnsupportedFormat, "format %q is not supported by this server", row.Format)
	}
	f, err := s.store.Open(ctx, row.ReportKey)
	if errors.Is(err, storage.ErrNotFound) {
		return parser.Report{}, fail(CodeReportMissing, "the stored report no longer exists")
	}
	if err != nil {
		return parser.Report{}, fmt.Errorf("opening report of scan %d: %w", row.ID, err)
	}
	defer f.Close()

	var r io.Reader = bufio.NewReaderSize(f, 64*1024)
	if row.ReportCompressed {
		zr, err := gzip.NewReader(r)
		if err != nil {
			return parser.Report{}, fail(CodeInvalidGzip, "the file starts like gzip but is not a valid gzip stream")
		}
		defer zr.Close()
		// Concatenated gzip members are a single report (as written by some tools).
		r = zr
	}
	r = &limitReader{r: r, remaining: s.limits.MaxReportSize, err: errReportTooLarge}

	rep, err := parser.RunInventory(ctx, p, r, func(f parser.Finding) error { return emit(&f) },
		func(c parser.Component) error { return onComponent(&c) })
	if err != nil {
		return parser.Report{}, s.classify(ctx, err)
	}
	return rep, nil
}

// classify turns a parse error into a scan failure (permanent) or passes it on to
// be retried.
func (s *Service) classify(ctx context.Context, err error) error {
	var pe *parser.Error
	switch {
	case ctx.Err() != nil:
		return err
	case errors.As(err, &pe):
		return fail(string(pe.Code), "%s", pe.Error())
	case errors.Is(err, errTooManyFindings):
		return fail(CodeTooManyFindings, "the report has more than %d findings (import.max_findings_per_scan)", s.limits.MaxFindingsPerScan)
	case errors.Is(err, errReportTooLarge):
		return fail(CodeReportTooLarge, "the decompressed report is larger than %d bytes (import.max_report_size)", s.limits.MaxReportSize)
	case errors.Is(err, gzip.ErrChecksum), errors.Is(err, gzip.ErrHeader):
		// A truncated gzip stream ends the JSON early and is reported as invalid_json.
		return fail(CodeInvalidGzip, "the gzip stream is corrupt")
	default:
		return err
	}
}

// failJob records a failed scan in the transaction that gives its job up.
func (s *Service) failJob(ctx context.Context, tx *sql.Tx, job jobs.Job, cause error) error {
	var p processPayload
	if err := job.Decode(&p); err != nil {
		return nil //nolint:nilerr // without a scan ID there is no scan to mark failed
	}
	code, message := CodeProcessingFailed, "processing failed repeatedly; the server log has details (job "+strconv.FormatInt(job.ID, 10)+")"
	var f *failure
	if errors.As(cause, &f) {
		code, message = f.code, f.message
	}
	if _, err := db.New(tx).FailScan(ctx, db.FailScanParams{
		ErrorCode:    code,
		ErrorMessage: truncate(message, 1000),
		FinishedAt:   nullTime(s.now()),
		ID:           p.ScanID,
	}); err != nil {
		return fmt.Errorf("failing scan %d: %w", p.ScanID, err)
	}
	s.log.InfoContext(ctx, "scan failed", "scan_id", p.ScanID, "code", code)
	return nil
}

func nullTime(t time.Time) sql.NullTime {
	return sql.NullTime{Time: t, Valid: !t.IsZero()}
}

// truncate shortens s to at most n runes.
func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
