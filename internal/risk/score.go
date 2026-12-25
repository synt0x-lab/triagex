package risk

import (
	"slices"
	"strconv"
	"strings"

	"github.com/synt0x-lab/triagex/internal/severity"
)

// The formula, in integers so that the database and Go agree exactly:
//
//	base     severity points
//	threat   KEV points if the CVE is in KEV, else EPSS points × min(1, band / full_at)
//	         (in hundredths of a point, rounded down)
//	context  criticality × exposure × environment multipliers (hundredths each)
//	tags     the sum of the modifiers of the asset's effective tags, within ±20
//	score    round half up of (base + threat) × context + tags, within 0 and 100
//
// (base × 100 + threat) × context is in 10⁻⁸ points; scale is one point.
const scale = 100_000_000

// Threat sources.
const (
	ThreatKEV  = "kev"
	ThreatEPSS = "epss"
	ThreatNone = "none"
)

// Inputs are what a finding's score depends on.
type Inputs struct {
	Severity severity.Level
	KEV      bool
	// EPSSBand is the EPSS band of the finding's CVE in hundredths, or -1 without a score.
	EPSSBand int
	// Criticality is the effective criticality (the product's when the asset inherits).
	Criticality, Exposure, Environment string
	// Tags are the asset's effective tags (its own and its product's).
	Tags []string
}

// TagModifier is a tag of the finding's asset that the policy weighs.
type TagModifier struct {
	Tag      string
	Modifier int
}

// Breakdown explains a score: "why 87?".
type Breakdown struct {
	Base int
	// ThreatSource is ThreatKEV, ThreatEPSS or ThreatNone; Threat is in hundredths of
	// a point.
	ThreatSource string
	Threat       int
	Criticality  Multiplier
	Exposure     Multiplier
	Environment  Multiplier
	// Tags are the weighed tags, by name; TagTotal is their sum within ±20.
	Tags     []TagModifier
	TagTotal int
	Score    int
}

// Compute returns the score of a finding and how it came about.
func (p *Policy) Compute(in *Inputs) Breakdown {
	b := Breakdown{Base: p.Severity[in.Severity], ThreatSource: ThreatNone}
	if _, ok := p.Severity[in.Severity]; !ok {
		b.Base = p.Severity[severity.Unknown]
	}
	switch {
	case in.KEV:
		b.ThreatSource, b.Threat = ThreatKEV, p.KEV*100
	case in.EPSSBand >= 0:
		b.ThreatSource = ThreatEPSS
		b.Threat = p.EPSS.Points * min(in.EPSSBand, int(p.EPSS.FullAt)) * 100 / int(p.EPSS.FullAt)
	}
	b.Criticality = multiplier(p.Criticality, in.Criticality)
	b.Exposure = multiplier(p.Exposure, in.Exposure)
	b.Environment = multiplier(p.Environment, in.Environment)
	for _, t := range slices.Sorted(slices.Values(in.Tags)) {
		if m, ok := p.Tags[t]; ok && (len(b.Tags) == 0 || b.Tags[len(b.Tags)-1].Tag != t) {
			b.Tags = append(b.Tags, TagModifier{Tag: t, Modifier: m})
			b.TagTotal += m
		}
	}
	b.TagTotal = max(-MaxTagModifier, min(MaxTagModifier, b.TagTotal))
	total := int64(b.Base*100+b.Threat)*int64(b.Criticality)*int64(b.Exposure)*int64(b.Environment) + int64(b.TagTotal)*scale
	b.Score = int(min(100, (max(0, total)+scale/2)/scale))
	return b
}

// multiplier returns the multiplier of a context value; 1 for a value the policy
// does not know.
func multiplier(m map[string]Multiplier, v string) Multiplier {
	if x, ok := m[v]; ok {
		return x
	}
	return 100
}

// scoreSQL returns the SQL expression of the score of the finding f, on the asset a
// of the product p, with its intelligence fi (LEFT JOIN finding_intel), as the
// formula of Compute. tagIDs are the IDs of the policy's tags with their modifiers.
// The weights are validated integers, written into the statement as literals.
func (p *Policy) scoreSQL(tagIDs map[int64]int) string {
	itoa := strconv.Itoa
	var b strings.Builder
	cases := func(column string, m map[string]Multiplier, keys []string) {
		b.WriteString("(CASE " + column)
		for _, k := range keys {
			b.WriteString(" WHEN '" + k + "' THEN " + itoa(int(m[k])))
		}
		b.WriteString(" ELSE 100 END)")
	}
	b.WriteString("LEAST(100, (GREATEST(0, (")
	// base × 100
	b.WriteString("(CASE f.effective_severity")
	for _, l := range severity.Levels {
		b.WriteString(" WHEN '" + string(l) + "' THEN " + itoa(p.Severity[l]))
	}
	b.WriteString(" ELSE " + itoa(p.Severity[severity.Unknown]) + " END) * 100")
	// + threat
	full := itoa(int(p.EPSS.FullAt))
	b.WriteString(" + IF(COALESCE(fi.kev, FALSE), " + itoa(p.KEV*100) + ", IF(fi.epss_band IS NULL, 0, (" +
		itoa(p.EPSS.Points) + " * LEAST(CAST(fi.epss_band * 100 AS SIGNED), " + full + ") * 100) DIV " + full + "))")
	b.WriteString(") * ")
	cases("IF(a.criticality = 'inherit', p.criticality, a.criticality)", p.Criticality, Criticalities)
	b.WriteString(" * ")
	cases("a.exposure", p.Exposure, Exposures)
	b.WriteString(" * ")
	cases("a.environment", p.Environment, Environments)
	if len(tagIDs) > 0 {
		ids := slices.Sorted(func(yield func(int64) bool) {
			for id := range tagIDs {
				if !yield(id) {
					return
				}
			}
		})
		var in, when strings.Builder
		for i, id := range ids {
			if i > 0 {
				in.WriteString(", ")
			}
			s := strconv.FormatInt(id, 10)
			in.WriteString(s)
			when.WriteString(" WHEN " + s + " THEN " + itoa(tagIDs[id]))
		}
		// The asset's effective tags: its own and its product's, each once.
		b.WriteString(" + LEAST(" + itoa(MaxTagModifier) + ", GREATEST(-" + itoa(MaxTagModifier) +
			", (SELECT COALESCE(SUM(CASE t.id" + when.String() + " ELSE 0 END), 0) FROM tags t WHERE t.id IN (" + in.String() + ")" +
			" AND (EXISTS (SELECT 1 FROM asset_tags xat WHERE xat.asset_id = a.id AND xat.tag_id = t.id)" +
			" OR EXISTS (SELECT 1 FROM product_tags xpt WHERE xpt.product_id = a.product_id AND xpt.tag_id = t.id))))) * " +
			strconv.Itoa(scale))
	}
	b.WriteString(") + " + strconv.Itoa(scale/2) + ") DIV " + strconv.Itoa(scale) + ")")
	return b.String()
}

// fromSQL is what scoreSQL reads: the findings with their asset, product and
// intelligence.
const fromSQL = "FROM findings f JOIN assets a ON a.id = f.asset_id JOIN products p ON p.id = a.product_id " +
	"LEFT JOIN finding_intel fi ON fi.finding_id = f.id"

// upsertSQL returns the statement that stores the scores of the findings that where
// selects.
func (p *Policy) upsertSQL(tagIDs map[int64]int, where string) string {
	return "INSERT INTO finding_risk (finding_id, product_id, score)\nSELECT * FROM (SELECT f.id, f.product_id, " +
		p.scoreSQL(tagIDs) + " AS score\n" + fromSQL +
		"\nWHERE " + where + ") AS s\nON DUPLICATE KEY UPDATE score = s.score"
}
