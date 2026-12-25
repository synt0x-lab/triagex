package finding

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/synt0x-lab/triagex/internal/audit"
	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding/db"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/risk"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// Service reads and triages findings on behalf of the caller identified by ctx
// and applies imports (BeginImport). Findings the caller may not see are reported
// as ErrNotFound.
type Service struct {
	db     *sql.DB
	authz  authz.Authorizer
	people People
	// audit records changes of approval policies (instance configuration).
	audit *audit.Recorder
	now   func() time.Time
	// queryTimeout bounds the list query (0: no bound); searches counts the running
	// full-text searches.
	queryTimeout time.Duration
	searches     *limiter
	// exports counts the running exports; exportMaxRows bounds their size.
	exports       *limiter
	exportMaxRows int
	exportBatch   int
}

// Options configure a Service.
type Options struct {
	DB         *sql.DB
	Authorizer authz.Authorizer
	// People checks and lists assignees; nil allows no assignee.
	People People
	// QueryTimeout bounds the execution time of the list query
	// (database.query_timeout); 0 does not bound it.
	QueryTimeout time.Duration
	// ExportMaxRows bounds the rows of an export (export.max_rows); 0
	// means DefaultExportMaxRows.
	ExportMaxRows int
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// NewService returns a finding service.
func NewService(opts Options) *Service {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	people := opts.People
	if people == nil {
		people = nobody{}
	}
	exportMaxRows := opts.ExportMaxRows
	if exportMaxRows <= 0 {
		exportMaxRows = DefaultExportMaxRows
	}
	return &Service{
		db: opts.DB, authz: opts.Authorizer, people: people, audit: audit.NewRecorder(now),
		now:           func() time.Time { return now().UTC().Truncate(time.Microsecond) },
		queryTimeout:  opts.QueryTimeout,
		searches:      newSearchLimiter(),
		exports:       newExportLimiter(),
		exportMaxRows: exportMaxRows,
		exportBatch:   exportBatchSize,
	}
}

// nobody is the People of a service without user directory: nobody is assignable.
type nobody struct{}

func (nobody) Assignable(context.Context, int64, authz.Resource) (bool, error) { return false, nil }

func (nobody) ListAssignable(context.Context, authz.Resource, string, int) ([]UserRef, error) {
	return []UserRef{}, nil
}

// Get returns a finding with its sources and occurrences.
func (s *Service) Get(ctx context.Context, id int64) (Detail, error) {
	q := db.New(s.db)
	row, err := q.GetFinding(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return Detail{}, ErrNotFound
	}
	if err != nil {
		return Detail{}, fmt.Errorf("finding: reading finding %d: %w", id, err)
	}
	res := authz.Product(row.TeamID, row.ProductID)
	if err := s.authorize(ctx, authz.FindingView, res); err != nil {
		return Detail{}, err
	}
	rp, err := risk.Current(ctx, s.db)
	if err != nil {
		return Detail{}, err
	}
	d := Detail{
		Finding:                (*findingRow)(&row).toFinding(s.now(), &rp.Priorities),
		SourceType:             row.SourceType,
		ResolvedSeverity:       severity.Level(row.Severity),
		ResolvedSeveritySource: severity.Source(row.SeveritySource),
	}
	if row.KevDateAdded.Valid {
		d.KEVEntry = &KEVEntry{
			DateAdded: row.KevDateAdded.Time, DueDate: row.KevDueDate.Time, Ransomware: row.KevRansomware.Bool,
			Vendor: row.KevVendor.String, Product: row.KevProduct.String, Name: row.KevName.String,
			RequiredAction: row.KevRequiredAction.String,
		}
	}
	if row.SeverityOverride.Valid {
		d.SeverityOverride = &SeverityOverride{
			Severity:      severity.Level(row.SeverityOverride.String),
			Justification: row.SeverityOverrideReason,
			By: UserRef{
				ID: row.SeverityOverrideBy.Int64, Username: row.OverrideUsername,
				DisplayName: row.OverrideDisplayName, Disabled: row.OverrideDisabledAt.Valid,
			},
			At: row.SeverityOverrideAt.Time,
		}
		if row.SeverityOverrideApprovedBy.Valid {
			d.SeverityOverride.ApprovedBy = &UserRef{
				ID: row.SeverityOverrideApprovedBy.Int64, Username: row.OverrideApproverUsername,
				DisplayName: row.OverrideApproverDisplayName, Disabled: row.OverrideApproverDisabledAt.Valid,
			}
		}
	}
	if d.RiskBreakdown, err = s.riskBreakdown(ctx, q, &row, &rp, d.Severity); err != nil {
		return Detail{}, err
	}
	caps, err := s.capabilities(ctx, res)
	if err != nil {
		return Detail{}, err
	}
	if d.AllowedActions, err = s.allowedActions(ctx, res, caps); err != nil {
		return Detail{}, err
	}
	policy, err := s.policyOf(ctx, q, row.ProductID)
	if err != nil {
		return Detail{}, err
	}
	d.TriageOptions = triageOptions(&policy, caps, &d)
	if row.PendingProposalID.Valid {
		proposals, err := s.proposalsByID(ctx, q, []int64{row.PendingProposalID.Int64})
		if err != nil {
			return Detail{}, err
		}
		if len(proposals) == 1 {
			p := &proposals[0]
			userID, _ := actor(ctx)
			p.setPermissions(&policy, caps, userID)
			d.PendingProposal = p
		}
	}

	sources, err := q.ListSourcesOfFinding(ctx, id)
	if err != nil {
		return Detail{}, fmt.Errorf("finding: reading sources of finding %d: %w", id, err)
	}
	d.Sources = make([]Source, 0, len(sources))
	for i := range sources {
		d.Sources = append(d.Sources, sourceFromRow(&sources[i]))
	}

	occurrences, err := q.ListOccurrencesOfFinding(ctx, id)
	if err != nil {
		return Detail{}, fmt.Errorf("finding: reading occurrences of finding %d: %w", id, err)
	}
	d.Occurrences = make([]Occurrence, 0, len(occurrences))
	scanIDs := make([]int64, 0, 2*len(occurrences)+len(d.Sources))
	for i := range d.Sources {
		scanIDs = append(scanIDs, d.Sources[i].LastScanID)
	}
	for i := range occurrences {
		r := &occurrences[i]
		scanIDs = append(scanIDs, r.FirstScanID, r.LastScanID)
		if r.MitigatedScanID.Valid {
			scanIDs = append(scanIDs, r.MitigatedScanID.Int64)
		}
		var confirmedBy *UserRef
		if r.MitigationConfirmedBy.Valid {
			confirmedBy = &UserRef{
				ID: r.MitigationConfirmedBy.Int64, Username: r.ConfirmerUsername, DisplayName: r.ConfirmerDisplayName,
				Disabled: r.ConfirmerDisabledAt.Valid,
			}
		}
		d.Occurrences = append(d.Occurrences, Occurrence{
			MitigatedScanID:       r.MitigatedScanID.Int64,
			MitigationConfirmedBy: confirmedBy,
			ID:                    r.ID,
			Version:               VersionRef{ID: r.VersionID, Name: r.VersionName, State: catalog.VersionState(r.VersionState)},
			Status:                Status(r.Status),
			TriageState:           TriageState(r.TriageState),
			DecisionID:            r.DecisionID.Int64,
			FirstSeenAt:           r.FirstSeenAt,
			LastSeenAt:            r.LastSeenAt,
			MitigatedAt:           r.MitigatedAt.Time,
			ReopenedAt:            r.ReopenedAt.Time,
			ReopenCount:           int(r.ReopenCount),
			FirstScanID:           r.FirstScanID,
			LastScanID:            r.LastScanID,
			FixState:              parser.FixState(r.FixState),
			Sources:               []OccurrenceSource{},
		})
	}
	reported, err := q.ListOccurrenceSourcesOfFinding(ctx, id)
	if err != nil {
		return Detail{}, fmt.Errorf("finding: reading occurrence sources of finding %d: %w", id, err)
	}
	byOccurrence := make(map[int64]*Occurrence, len(d.Occurrences))
	for i := range d.Occurrences {
		byOccurrence[d.Occurrences[i].ID] = &d.Occurrences[i]
	}
	for _, r := range reported {
		if o := byOccurrence[r.OccurrenceID]; o != nil {
			o.Sources = append(o.Sources, OccurrenceSource{
				SourceID: r.SourceID, Present: r.Present, InstalledVersion: r.InstalledVersion,
				FixedVersions: splitVersions(r.FixedVersions), FixState: parser.FixState(r.FixState),
				LastSeenAt: r.LastSeenAt,
			})
		}
	}

	scans, err := q.ListScansByID(ctx, sortedUnique(scanIDs))
	if err != nil {
		return Detail{}, fmt.Errorf("finding: reading scans of finding %d: %w", id, err)
	}
	d.Scans = make([]ScanRef, 0, len(scans))
	for i := range scans {
		r := &scans[i]
		d.Scans = append(d.Scans, ScanRef{
			ID: r.ID, Format: parser.Format(r.Format), Tool: r.ToolName, Status: r.Status, UploadedAt: r.UploadedAt,
			Version:      VersionRef{ID: r.VersionID.Int64, Name: r.VersionName, State: catalog.VersionState(r.VersionState)},
			UploaderName: r.UploaderName, TokenName: r.TokenName, Partial: !r.CloseMissing,
		})
	}

	if d.Decisions, err = s.decisions(ctx, q, id); err != nil {
		return Detail{}, err
	}
	return d, nil
}

// decisions returns the decisions in effect for a finding, newest first.
func (s *Service) decisions(ctx context.Context, q *db.Queries, id int64) ([]Decision, error) {
	rows, err := q.ListOpenDecisionsOfFinding(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("finding: reading decisions of finding %d: %w", id, err)
	}
	out := make([]Decision, 0, len(rows))
	var scoped []int64
	for i := range rows {
		r := &rows[i]
		d := Decision{
			ID: r.ID, State: TriageState(r.State), Justification: r.Justification, ExpiresAt: r.ExpiresAt.Time,
			Scope:      VersionScope(r.VersionScope),
			DecidedBy:  UserRef{ID: r.DecidedBy, Username: r.Username, DisplayName: r.DisplayName, Disabled: r.DisabledAt.Valid},
			ProposalID: r.ProposalID.Int64,
			CreatedAt:  r.CreatedAt,
		}
		if r.ApprovedBy.Valid {
			d.ApprovedBy = &UserRef{
				ID: r.ApprovedBy.Int64, Username: r.ApproverUsername, DisplayName: r.ApproverDisplayName,
				Disabled: r.ApproverDisabledAt.Valid,
			}
		}
		if r.DuplicateOfID.Valid {
			d.DuplicateOf = &Ref{ID: r.DuplicateOfID.Int64, Title: r.DuplicateOfTitle}
		}
		if d.Scope == ScopeVersions {
			scoped = append(scoped, d.ID)
		}
		out = append(out, d)
	}
	if len(scoped) == 0 {
		return out, nil
	}
	versions, err := q.ListDecisionVersions(ctx, scoped)
	if err != nil {
		return nil, fmt.Errorf("finding: reading decision versions of finding %d: %w", id, err)
	}
	for i := range out {
		for _, v := range versions {
			if v.DecisionID == out[i].ID {
				out[i].VersionIDs = append(out[i].VersionIDs, v.VersionID)
			}
		}
	}
	return out, nil
}

// findingRow is a finding read by ID.
type findingRow db.GetFindingRow

func (r *findingRow) toFinding(now time.Time, pr *risk.Priorities) Finding {
	status := StatusMitigated
	if r.OpenCount > 0 {
		status = StatusOpen
	}
	level, source := severity.Level(r.Severity), severity.Source(r.SeveritySource)
	if r.SeverityOverride.Valid {
		level, source = severity.Level(r.SeverityOverride.String), SeveritySourceOverride
	}
	var assignee *UserRef
	if r.AssigneeID.Valid {
		assignee = &UserRef{
			ID: r.AssigneeID.Int64, Username: r.AssigneeUsername, DisplayName: r.AssigneeDisplayName,
			Disabled: r.AssigneeDisabledAt.Valid,
		}
	}
	return Finding{
		ID:              r.ID,
		Product:         ProductRef{ID: r.ProductID, TeamID: r.TeamID, Slug: r.ProductSlug, Name: r.ProductName},
		Asset:           AssetRef{ID: r.AssetID, Type: catalog.AssetType(r.AssetType), Name: r.AssetName},
		Kind:            parser.Kind(r.Kind),
		Title:           r.Title,
		RuleID:          r.RuleID,
		VulnerabilityID: r.VulnerabilityID,
		Package:         r.Package,
		Severity:        level,
		SeveritySource:  source,
		Status:          status,
		OccurrenceCount: int(r.OccurrenceCount),
		OpenCount:       int(r.OpenCount),
		ActiveCount:     int(r.ActiveCount),
		TriageState:     TriageState(r.TriageState),
		TriageMixed:     r.TriageMixed != 0,
		Assignee:        assignee,
		TriageRevision:  int(r.TriageRevision),
		ProposalPending: r.PendingProposalID.Valid,
		FirstSeenAt:     r.FirstSeenAt,
		LastSeenAt:      r.LastSeenAt,
		SLA:             newSLA(r.SlaDays, r.SlaWarningDays, r.SlaGraceUntil, r.SlaDueAt, r.CountedActiveCount, now),
		FixState:        parser.FixState(r.FixState),
		KEV:             r.Kev,
		EPSS:            epssOf(r.Epss, r.EpssPercentile),
		Risk:            riskOf(r.RiskScore, pr),
	}
}

// splitVersions returns the canonical fixed versions of occurrence_sources as a
// list.
func splitVersions(s string) []string {
	if s == "" {
		return []string{}
	}
	return strings.Split(s, ", ")
}

func sourceFromRow(r *db.ListSourcesOfFindingRow) Source {
	src := Source{
		ID:             r.ID,
		Format:         parser.Format(r.Format),
		Tool:           r.Tool,
		Kind:           parser.Kind(r.Kind),
		RuleID:         r.RuleID,
		Title:          r.Title,
		ToolSeverity:   r.ToolSeverity,
		Severity:       severity.Level(r.Severity),
		SeveritySource: severity.Source(r.SeveritySource),
		Confidence:     severity.Confidence(r.Confidence),
		FirstSeenAt:    r.FirstSeenAt,
		LastSeenAt:     r.LastSeenAt,
		LastScanID:     r.LastScanID,
	}
	if r.CvssScore.Valid {
		if score, err := strconv.ParseFloat(r.CvssScore.String, 64); err == nil {
			src.CVSS = &severity.CVSS{Version: r.CvssVersion, Vector: r.CvssVector, Score: score}
		}
	}
	// Written by this package; a decoding error leaves the details empty.
	_ = json.Unmarshal(r.Details, &src.Details)
	return src
}

// epssOf returns the EPSS score of the current load's columns, nil without one.
func epssOf(score, percentile sql.NullString) *EPSS {
	if !score.Valid {
		return nil
	}
	return &EPSS{Score: score.String, Percentile: percentile.String}
}
