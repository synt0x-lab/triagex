// Package notify delivers notifications: the dispatcher turns outbox
// events (package notify/outbox) into in-app notifications, digest items and e-mails
// for the people who should know and may know; jobs announce deadlines, send the
// daily digest and the e-mails; the service lets people read their notifications and
// set their preferences.
package notify

import (
	"slices"

	"github.com/synt0x-lab/triagex/internal/authz"
)

// Kind is the kind of a notification, the unit of preferences.
type Kind string

// Kinds.
const (
	KindMention         Kind = "mention"
	KindAssigned        Kind = "assigned"
	KindProposalWaiting Kind = "proposal_waiting"
	KindProposalDecided Kind = "proposal_decided"
	KindHeldWaiting     Kind = "held_waiting"
	KindSLADueSoon      Kind = "sla_due_soon"
	KindSLAOverdue      Kind = "sla_overdue"
	KindRiskExpiring    Kind = "risk_acceptance_expiring"
	KindVersionEOL      Kind = "version_end_of_life"
	// KindVersionArchived: versions with open findings were archived automatically;
	// the count is the number of versions.
	KindVersionArchived Kind = "version_archived"
	// KindArchived: a person archived an asset, product or team, and findings stopped
	// counting. For a team it has no product, and is then never part of a digest.
	KindArchived Kind = "archived"
	// KindAccountsDisabled: the daily job disabled people who had not logged in
	// through single sign-on for a while; for the Security Leads and
	// instance administrators; the count is the number of accounts. It has no
	// product, so it is never part of a digest.
	KindAccountsDisabled Kind = "accounts_disabled_inactive"
	// KindIntelProblem: vulnerability intelligence is stale, or its download has
	// failed for three days; for instance administrators (settings.manage,
	// global), once until it recovers. It has no product, so it is never part of a
	// digest.
	KindIntelProblem Kind = "intel_problem"
	// KindAccountSecurity is always delivered immediately, by e-mail too.
	KindAccountSecurity Kind = "account_security"
	// KindDigest is the in-app notification of one product's digest items; it has no
	// preference of its own.
	KindDigest Kind = "digest"
)

// Kinds lists the kinds that have preferences, in the order the UI shows them.
var Kinds = []Kind{
	KindMention, KindAssigned, KindProposalDecided, KindProposalWaiting, KindHeldWaiting,
	KindSLADueSoon, KindSLAOverdue, KindRiskExpiring, KindVersionEOL, KindArchived, KindVersionArchived,
	KindAccountsDisabled, KindIntelProblem, KindAccountSecurity,
}

// Valid reports whether k is a kind with preferences.
func (k Kind) Valid() bool { return slices.Contains(Kinds, k) }

// Configurable reports whether people can change the preference of k.
func (k Kind) Configurable() bool { return k.Valid() && k != KindAccountSecurity }

// permission is what a person needs on the product of a notification of kind k: at
// fan-out, and again before each attempt to send its e-mail. Empty for
// notifications about the person's own account and for digests, whose items were
// checked when the digest was built. Held mitigations also accept
// finding.triage.approve (Service.allowed).
func (k Kind) permission() authz.Permission {
	switch k {
	case KindAccountSecurity, KindDigest:
		return ""
	case KindVersionEOL, KindVersionArchived, KindArchived:
		return authz.CatalogView
	case KindAccountsDisabled:
		// Or sla_policy.manage, in the global scope (Service.allowed).
		return authz.UserManage
	case KindIntelProblem:
		return authz.SettingsManage
	case KindHeldWaiting:
		return authz.FindingTriage
	default:
		return authz.FindingView
	}
}

// Delivery is when a notification of a kind reaches a person.
type Delivery string

// Deliveries.
const (
	DeliveryImmediate Delivery = "immediate"
	DeliveryDigest    Delivery = "digest"
	DeliveryOff       Delivery = "off"
	// DeliveryAuto (default of proposals and held mitigations only): immediate when
	// the person's role on the product is scoped to its team or the product, digest
	// when it is global.
	DeliveryAuto Delivery = "auto"
)

// Deliveries lists the deliveries people can choose.
var Deliveries = []Delivery{DeliveryImmediate, DeliveryDigest, DeliveryOff}

// Valid reports whether d can be chosen.
func (d Delivery) Valid() bool { return slices.Contains(Deliveries, d) }

// Preference is how a person receives a kind.
type Preference struct {
	Kind     Kind
	Delivery Delivery
	Email    bool
	// Default reports whether the person kept the default.
	Default bool
}

// DefaultPreference returns the default preference of k.
func DefaultPreference(k Kind) Preference {
	p := Preference{Kind: k, Delivery: DeliveryImmediate, Email: true, Default: true}
	switch k {
	case KindProposalWaiting, KindHeldWaiting:
		p.Delivery = DeliveryAuto
	case KindSLADueSoon, KindSLAOverdue, KindRiskExpiring, KindVersionArchived:
		p.Delivery = DeliveryDigest
	}
	return p
}
