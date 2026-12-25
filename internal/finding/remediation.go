package finding

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"golang.org/x/sync/errgroup"

	"github.com/synt0x-lab/triagex/internal/authz"
	"github.com/synt0x-lab/triagex/internal/finding/db"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/platform/database"
	"github.com/synt0x-lab/triagex/internal/severity"
)

// MaxRemediationGroups bounds the groups of a remediation view.
const MaxRemediationGroups = 500

// Remediation is the remediation view of a version or of a product's default
// versions: what upgrading which package fixes.
type Remediation struct {
	// Groups are ordered by their severity counts, most critical first, then by the
	// number of findings and the package.
	Groups []RemediationGroup
	// Truncated reports that there were more than MaxRemediationGroups groups.
	Truncated bool
	// Totals are the active vulnerabilities per fix state, so that clients can tell
	// how much of the work the groups cover.
	Totals map[parser.FixState]int
}

// RemediationGroup is a package at an installed version for which the tools report
// the same fixed versions.
type RemediationGroup struct {
	// Package is the package key (findings.package), the value of the list's package
	// filter.
	Package          string
	InstalledVersion string
	// FixedVersions as the tools report them, in a canonical (not a version) order.
	FixedVersions []string
	// Findings is the number of active vulnerabilities in the group, Assets the
	// number of assets they belong to, BySeverity their effective severities.
	Findings   int
	Assets     int
	BySeverity map[severity.Level]int
}

// VersionRemediation returns the remediation view of a version, with finding.view on
// its product; a version the caller does not see is ErrNotFound.
func (s *Service) VersionRemediation(ctx context.Context, versionID int64) (Remediation, error) {
	v, err := db.New(s.db).GetVersionProduct(ctx, versionID)
	if errors.Is(err, sql.ErrNoRows) {
		return Remediation{}, ErrNotFound
	}
	if err != nil {
		return Remediation{}, fmt.Errorf("finding: reading version %d: %w", versionID, err)
	}
	if err := s.authorize(ctx, authz.FindingView, authz.Product(v.TeamID, v.ProductID)); err != nil {
		return Remediation{}, err
	}
	q := s.reader()
	var rows []db.ListVersionRemediationRow
	var totals []db.CountVersionFixStatesRow
	err = both(ctx,
		func(ctx context.Context) (err error) {
			rows, err = q.ListVersionRemediation(ctx, db.ListVersionRemediationParams{
				VersionID: versionID, Limit: MaxRemediationGroups + 1,
			})
			return err
		},
		func(ctx context.Context) (err error) {
			totals, err = q.CountVersionFixStates(ctx, versionID)
			return err
		})
	if err != nil {
		return Remediation{}, remediationErr(err)
	}
	groups := make([]RemediationGroup, len(rows))
	for i, r := range rows {
		groups[i] = remediationGroup(db.ListProductRemediationRow(r))
	}
	out := newRemediation(groups)
	for _, t := range totals {
		out.Totals[parser.FixState(t.FixState)] = int(t.Findings)
	}
	return out, nil
}

// ProductRemediation returns the remediation view over the default versions of the
// product's assets that are not archived, with finding.view on the product; a
// product the caller does not see is ErrNotFound.
func (s *Service) ProductRemediation(ctx context.Context, productID int64) (Remediation, error) {
	if err := s.authorizeProduct(ctx, db.New(s.db), productID, authz.FindingView); err != nil {
		return Remediation{}, err
	}
	q := s.reader()
	var rows []db.ListProductRemediationRow
	var totals []db.CountProductFixStatesRow
	err := both(ctx,
		func(ctx context.Context) (err error) {
			rows, err = q.ListProductRemediation(ctx, db.ListProductRemediationParams{
				ProductID: productID, Limit: MaxRemediationGroups + 1,
			})
			return err
		},
		func(ctx context.Context) (err error) {
			totals, err = q.CountProductFixStates(ctx, productID)
			return err
		})
	if err != nil {
		return Remediation{}, remediationErr(err)
	}
	groups := make([]RemediationGroup, len(rows))
	for i, r := range rows {
		groups[i] = remediationGroup(r)
	}
	out := newRemediation(groups)
	for _, t := range totals {
		out.Totals[parser.FixState(t.FixState)] = int(t.Findings)
	}
	return out, nil
}

// reader returns the queries of the bounded read paths: every SELECT stops after
// database.query_timeout.
func (s *Service) reader() *db.Queries {
	return db.New(database.TimedReader(s.db, s.queryTimeout))
}

func newRemediation(groups []RemediationGroup) Remediation {
	out := Remediation{Groups: groups, Totals: make(map[parser.FixState]int, len(parser.FixStates))}
	if len(groups) > MaxRemediationGroups {
		out.Groups, out.Truncated = groups[:MaxRemediationGroups], true
	}
	for _, st := range parser.FixStates {
		out.Totals[st] = 0
	}
	return out
}

func remediationGroup(r db.ListProductRemediationRow) RemediationGroup {
	return RemediationGroup{
		Package: r.Package, InstalledVersion: r.InstalledVersion, FixedVersions: splitVersions(r.FixedVersions),
		Findings: int(r.Findings), Assets: int(r.Assets),
		BySeverity: map[severity.Level]int{
			severity.Critical: int(r.Critical), severity.High: int(r.High), severity.Medium: int(r.Medium),
			severity.Low: int(r.Low), severity.Info: int(r.Info), severity.Unknown: int(r.Unknown),
		},
	}
}

// remediationErr maps a failed remediation read: MySQL stops it after
// database.query_timeout.
// both runs the groups and the totals of a remediation view at the same time, on two
// connections: each reads the same active occurrences (0.7 s and 0.6 s for the
// largest product at 5 million findings). The first error cancels the other.
func both(ctx context.Context, a, b func(context.Context) error) error {
	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error { return a(ctx) })
	g.Go(func() error { return b(ctx) })
	return g.Wait()
}

func remediationErr(err error) error {
	if database.IsQueryTimeout(err) {
		return ErrQueryTimeout
	}
	return fmt.Errorf("finding: reading the remediation view: %w", err)
}
