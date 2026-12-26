package importer

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/synt0x-lab/triagex/internal/catalog"
	"github.com/synt0x-lab/triagex/internal/finding"
	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/license"
	licensedb "github.com/synt0x-lab/triagex/internal/license/db"
	"github.com/synt0x-lab/triagex/internal/platform/database"
)

// JobLicenseReevaluate is the kind of the job that applies a changed license policy
// to the stored components: enqueued by every change, and periodic.
const JobLicenseReevaluate = license.JobReevaluate

// ReasonLicensePolicy is the reason of the history events of a re-evaluation.
const ReasonLicensePolicy = "license_policy"

const (
	// reevaluateChunk is the number of version components read per query while
	// looking for the scopes a change affects.
	reevaluateChunk = 10_000
	// reevaluateAttempts bounds the retries of a scope's transaction after deadlocks.
	reevaluateAttempts = 3
	// reevaluateRounds bounds the runs of one job: a change made during a run (whose
	// own job found the lock taken) is applied by another round of the running job.
	reevaluateRounds = 3
)

// ReevaluationStats are what a re-evaluation did.
type ReevaluationStats struct {
	// Full: everything was evaluated (first run, new normalizer, OS packages switched).
	Full bool
	// Scanned are the version components read; Scopes the scopes re-applied.
	Scanned int
	Scopes  int
	// Skipped are affected scopes of versions that are end of life or archived:
	// their findings stay as they are.
	Skipped int
	Changes finding.Counts
	// Busy: another run held the lock; this one did nothing.
	Busy bool
}

type scopeKey struct {
	versionID int64
	format    string
	tool      string
}

// runLicenseReevaluation is the job: it runs until the policy is applied, at most
// reevaluateRounds times, unless another run holds the lock (that run goes on).
func (s *Service) runLicenseReevaluation(ctx context.Context) error {
	for range reevaluateRounds {
		st, err := s.ReevaluateLicenses(ctx)
		if err != nil || st.Busy {
			return err
		}
		stored, err := license.Load(ctx, licensedb.New(s.db))
		if err != nil || !stored.Pending() {
			return err
		}
	}
	return nil
}

// ReevaluateLicenses applies the license policy to the stored components when it
// changed since the last run. It compares the policy with the one last
// applied: only scopes (version, format, tool) with a license text whose findings
// differ are re-applied, each in its own transaction under its asset's import lock,
// as if the scope's last scan had reported the new license findings. The first run,
// a new normalizer and a change of include_os_packages evaluate everything. Versions
// that are end of life or archived keep their findings. Imports meanwhile evaluate
// with the policy in force, so a change during the run is applied by the next.
func (s *Service) ReevaluateLicenses(ctx context.Context) (ReevaluationStats, error) {
	var st ReevaluationStats
	lq := licensedb.New(s.db)
	stored, err := license.Load(ctx, lq)
	if err != nil {
		return st, err
	}
	if !stored.Pending() {
		return st, nil
	}
	// One run at a time: a long run outlasts the job's interval, and another
	// instance may claim the next one.
	locker, err := database.NewLocker(ctx, s.db)
	if err != nil {
		return st, err
	}
	defer func() { _ = locker.Close() }()
	if err := locker.Lock(ctx, "license/reevaluate", 0); errors.Is(err, database.ErrLockTimeout) {
		st.Busy = true
		return st, nil
	} else if err != nil {
		return st, err
	}
	// Read again under the lock: the run that held it may have applied the policy.
	if stored, err = license.Load(ctx, lq); err != nil || !stored.Pending() {
		return st, err
	}
	started := s.now()
	policy := stored.Policy
	current := license.NewEvaluator(&policy)
	var previous *license.Evaluator
	if e := stored.Evaluated; e != nil && e.Normalizer == license.NormalizerVersion && e.IncludeOSPackages == policy.IncludeOSPackages {
		previous = license.NewEvaluator(&e.Policy)
	}
	st.Full = previous == nil

	// A license text affects a scope when its findings differ between the policies
	// (or, in full runs, when it has findings at all).
	affects := map[string]bool{}
	changed := func(text string) bool {
		if v, ok := affects[text]; ok {
			return v
		}
		now := current.Decisions(text)
		v := len(now) > 0
		if previous != nil {
			v = !slices.Equal(now, previous.Decisions(text))
		}
		affects[text] = v
		return v
	}
	scopes := map[scopeKey]bool{}
	for after := int64(0); ; {
		rows, err := lq.ListLicenseTexts(ctx, licensedb.ListLicenseTextsParams{ID: after, Limit: reevaluateChunk})
		if err != nil {
			return st, fmt.Errorf("reading version components: %w", err)
		}
		for _, r := range rows {
			if changed(r.Licenses) {
				scopes[scopeKey{r.VersionID, r.Format, r.Tool}] = true
			}
		}
		st.Scanned += len(rows)
		if len(rows) < reevaluateChunk {
			break
		}
		after = rows[len(rows)-1].ID
	}
	if st.Full {
		// Findings of a former evaluation may have no cause any more.
		rows, err := lq.ListScopesWithLicenseFindings(ctx)
		if err != nil {
			return st, fmt.Errorf("reading scopes with license findings: %w", err)
		}
		for _, r := range rows {
			scopes[scopeKey{r.VersionID, r.Format, r.Tool}] = true
		}
	}

	if err := s.reapplyScopes(ctx, locker, &policy, scopes, &st); err != nil {
		return st, err
	}
	if err := license.MarkEvaluated(ctx, lq, &policy, stored.Revision, s.now()); err != nil {
		return st, err
	}
	s.log.InfoContext(ctx, "license policy applied", "revision", stored.Revision, "full", st.Full,
		"components", st.Scanned, "scopes", st.Scopes, "skipped", st.Skipped,
		"new", st.Changes.New, "reopened", st.Changes.Reopened, "mitigated", st.Changes.Mitigated,
		"duration", time.Since(started).Round(time.Millisecond))
	return st, nil
}

// target is a scope with its version's asset and product.
type target struct {
	scopeKey
	assetID, productID int64
}

// reapplyScopes re-applies the license findings of scopes with policy, grouped by
// asset in ID order under the asset's import lock.
func (s *Service) reapplyScopes(ctx context.Context, locker *database.Locker, policy *license.Policy, scopes map[scopeKey]bool, st *ReevaluationStats) error {
	if len(scopes) == 0 {
		return nil
	}
	lq := licensedb.New(s.db)
	versions := map[int64]*licensedb.GetVersionTargetRow{}
	var targets []target
	for _, k := range slices.SortedFunc(maps.Keys(scopes), compareScopes) {
		v, ok := versions[k.versionID]
		if !ok {
			row, err := lq.GetVersionTarget(ctx, k.versionID)
			if errors.Is(err, sql.ErrNoRows) {
				continue // deleted meanwhile
			}
			if err != nil {
				return fmt.Errorf("reading version %d: %w", k.versionID, err)
			}
			v = &row
			versions[k.versionID] = v
		}
		if state := catalog.VersionState(v.State); state != catalog.VersionActive && state != catalog.VersionMaintained {
			st.Skipped++
			continue
		}
		targets = append(targets, target{scopeKey: k, assetID: v.AssetID, productID: v.ProductID})
	}
	slices.SortStableFunc(targets, func(a, b target) int { return cmp.Compare(a.assetID, b.assetID) })

	ev := license.NewEvaluator(policy)
	for i := 0; i < len(targets); {
		asset := targets[i].assetID
		lock := finding.AssetLock(asset)
		if err := locker.Lock(ctx, lock, importLockWait); err != nil {
			return err
		}
		for ; i < len(targets) && targets[i].assetID == asset; i++ {
			if err := s.reapplyScope(ctx, ev, &targets[i], st); err != nil {
				_ = locker.Unlock(ctx, lock)
				return err
			}
		}
		if err := locker.Unlock(ctx, lock); err != nil {
			return err
		}
	}
	return nil
}

func compareScopes(a, b scopeKey) int {
	return cmp.Or(cmp.Compare(a.versionID, b.versionID), cmp.Compare(a.format, b.format), cmp.Compare(a.tool, b.tool))
}

// reapplyScope re-applies the license findings of one scope in a transaction.
func (s *Service) reapplyScope(ctx context.Context, ev *license.Evaluator, t *target, st *ReevaluationStats) error {
	var counts finding.Counts
	var err error
	for range reevaluateAttempts {
		err = database.InTxWith(ctx, s.db, database.ReadCommitted, func(tx *sql.Tx) error {
			imp, err := s.findings.BeginReapply(ctx, tx, finding.ReapplyParams{
				ProductID: t.productID, AssetID: t.assetID, VersionID: t.versionID,
				Format: parser.Format(t.format), Tool: t.tool, Kind: parser.KindLicense, Reason: ReasonLicensePolicy,
			})
			if err != nil {
				return err
			}
			rows, err := licensedb.New(tx).ListScopeComponents(ctx, licensedb.ListScopeComponentsParams{
				VersionID: t.versionID, Format: t.format, Tool: t.tool,
			})
			if err != nil {
				return fmt.Errorf("reading the components of version %d: %w", t.versionID, err)
			}
			comps := make([]*parser.Component, len(rows))
			for i := range rows {
				r := &rows[i]
				comps[i] = &parser.Component{
					Name: r.Name, Version: r.ComponentVersion, PackageURL: r.PackageUrl, Ecosystem: r.Ecosystem,
					Dependency: parser.Dependency(r.Dependency), Licenses: r.Licenses,
				}
			}
			if err := addEvaluated(ctx, ev, t.tool, comps, imp, nil); err != nil {
				return err
			}
			if counts, err = imp.Finish(ctx); err != nil {
				return err
			}
			return imp.Settle(ctx)
		})
		if !database.IsDeadlock(err) {
			break
		}
	}
	switch {
	case errors.Is(err, finding.ErrNoScope):
		return nil // the scope's scan was never applied: nothing to re-apply
	case err != nil:
		return err
	}
	st.Scopes++
	st.Changes.New += counts.New
	st.Changes.Reopened += counts.Reopened
	st.Changes.Mitigated += counts.Mitigated
	st.Changes.Unchanged += counts.Unchanged
	return nil
}
