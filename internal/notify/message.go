package notify

import (
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Params are the display values of a notification, captured at fan-out: the UI
// renders the text from the kind and these values in the reader's language, and
// e-mails are rendered from them too. Text in them comes from people and tools and
// is shortened and stripped of control characters (clean).
type Params struct {
	// Title and Severity of the finding.
	Title    string `json:"title,omitempty"`
	Severity string `json:"severity,omitempty"`
	Product  string `json:"product,omitempty"`
	// Actor is the display name of the person who caused the event.
	Actor string `json:"actor,omitempty"`
	// Outcome of a decided proposal: approved, rejected or superseded.
	Outcome    string `json:"outcome,omitempty"`
	ProposalID int64  `json:"proposal_id,omitempty"`
	CommentID  int64  `json:"comment_id,omitempty"`
	ScanID     int64  `json:"scan_id,omitempty"`
	// Held is the number of held mitigations of a scan.
	Held int `json:"held,omitempty"`
	// Version and Asset of an end-of-life change or of a single archived version.
	Version   string `json:"version,omitempty"`
	VersionID int64  `json:"version_id,omitempty"`
	Asset     string `json:"asset,omitempty"`
	// Open is the number of open findings of automatically archived versions, or of
	// the findings that stopped counting when Object was archived, Overdue the overdue
	// ones of these.
	Open    int `json:"open,omitempty"`
	Overdue int `json:"overdue,omitempty"`
	// Object is what was archived: asset, product or team.
	Object  string `json:"object,omitempty"`
	AssetID int64  `json:"asset_id,omitempty"`
	Team    string `json:"team,omitempty"`
	TeamID  int64  `json:"team_id,omitempty"`
	// Days is the SSO inactivity setting of disabled accounts, or the age
	// of stale intelligence or how long its download has failed.
	Days int `json:"days,omitempty"`
	// Intel (kev, epss) and Problem (stale, download_failing) of an intelligence
	// notification.
	Intel   string `json:"intel,omitempty"`
	Problem string `json:"problem,omitempty"`
	// Action of an account security notification (the audit action).
	Action string `json:"action,omitempty"`
	// DueAt of a deadline.
	DueAt *time.Time `json:"due_at,omitempty"`
	// Items of a digest: events per kind.
	Items map[Kind]int `json:"items,omitempty"`
}

// Text limits of captured values (characters).
const (
	maxTitle = 200
	maxName  = 128
)

// clean returns s without control and bidirectional formatting characters, with
// runs of white space collapsed, shortened to limit characters: values from people
// and tools must not break e-mail lines or reorder displayed text.
func clean(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) || r == utf8.RuneError {
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > limit {
		s = strings.TrimRight(string(r[:limit-1]), " ") + "…"
	}
	return s
}

// Locales of e-mails. Each person has one stored, because only the browser knows the
// language of the web UI.
const (
	LocaleEnglish = "en"
	LocaleGerman  = "de"
)

// Locales lists the supported e-mail languages.
var Locales = []string{LocaleEnglish, LocaleGerman}

// message is one e-mail before rendering.
type message struct {
	Kind      Kind
	Locale    string
	Count     int
	FindingID int64
	ProductID int64
	Params    Params
	// Digest lists the products of a digest e-mail.
	Digest []digestProduct
}

// digestProduct is one product of a digest e-mail.
type digestProduct struct {
	ProductID int64
	Product   string
	Items     map[Kind]int
}

// renderer renders e-mails.
type renderer struct {
	// publicURL is the base of links, without a trailing slash.
	publicURL string
	// minimal leaves out finding titles, product names and actors.
	minimal bool
}

// texts are the e-mail texts of a language.
type texts struct {
	prefix, greeting, footer, minimalBody string
	subjects                              map[Kind]string
	lines                                 map[Kind]string
	digestItem                            map[Kind]string
	digestSubject                         string
	outcomes                              map[string]string
	actions                               map[string]string
	labels                                map[string]string
	// intel are the texts of intelligence notifications, by "kind.problem".
	intel map[string]string
	// objects name what was archived, with its name.
	objects map[string]string
}

var catalogs = map[string]texts{
	LocaleEnglish: {
		prefix:      "[TriageX] ",
		greeting:    "Hello %s,",
		footer:      "You receive this e-mail because of your notification settings in TriageX. Change them on your account page:",
		minimalBody: "There is something new for you in TriageX.",
		subjects: map[Kind]string{
			KindMention:          "You were mentioned in a comment",
			KindAssigned:         "Findings were assigned to you",
			KindProposalWaiting:  "A proposal waits for your approval",
			KindProposalDecided:  "Your proposal was decided",
			KindHeldWaiting:      "Held mitigations wait for confirmation",
			KindSLADueSoon:       "Findings are due soon",
			KindSLAOverdue:       "Findings are overdue",
			KindRiskExpiring:     "Risk acceptances expire soon",
			KindVersionEOL:       "A version was set to end of life",
			KindArchived:         "Findings stopped counting because of an archiving",
			KindVersionArchived:  "Versions with open findings were archived automatically",
			KindAccountsDisabled: "Inactive single sign-on accounts were disabled",
			KindIntelProblem:     "Vulnerability intelligence needs attention",
			KindAccountSecurity:  "Your account was changed",
		},
		lines: map[Kind]string{
			KindMention:          "%[1]s mentioned you in a comment on a finding.",
			KindAssigned:         "%[1]s assigned %[2]d finding(s) to you.",
			KindProposalWaiting:  "%[1]s proposed a triage change that you can approve or reject (%[2]d).",
			KindProposalDecided:  "Your proposal was %[3]s.",
			KindHeldWaiting:      "A scan held %[4]d mitigation(s); somebody must confirm or discard them.",
			KindSLADueSoon:       "%[2]d finding(s) will be due soon.",
			KindSLAOverdue:       "%[2]d finding(s) are overdue.",
			KindRiskExpiring:     "%[2]d risk acceptance(s) expire within 7 days.",
			KindVersionEOL:       "%[1]s set version %[5]s of %[6]s to end of life: its findings no longer have deadlines.",
			KindArchived:         "%[1]s archived %[11]s: %[8]d finding(s), %[12]d of them overdue, no longer count in SLAs and dashboards.",
			KindVersionArchived:  "%[2]d version(s) without a recent scan were archived automatically: %[8]d open finding(s) no longer count in SLAs and dashboards.",
			KindAccountsDisabled: "%[2]d account(s) were disabled because nobody logged in to them through single sign-on for %[9]d days. The next single sign-on login enables an account again.",
			KindIntelProblem:     "%[10]s",
			KindAccountSecurity:  "%[7]s. If this was not you, contact your administrator at once.",
		},
		digestSubject: "Your daily summary",
		digestItem: map[Kind]string{
			KindProposalWaiting: "%d proposal(s) wait for approval",
			KindHeldWaiting:     "%d scan(s) with held mitigations",
			KindSLADueSoon:      "%d finding(s) due soon",
			KindSLAOverdue:      "%d finding(s) became overdue",
			KindRiskExpiring:    "%d risk acceptance(s) expire within 7 days",
			KindMention:         "%d mention(s)",
			KindAssigned:        "%d finding(s) assigned to you",
			KindProposalDecided: "%d of your proposals decided",
			KindVersionEOL:      "%d version(s) set to end of life",
			KindArchived:        "%d asset(s), product(s) or team(s) archived with findings that counted",
			KindVersionArchived: "%d version(s) with open findings archived automatically",
		},
		outcomes: map[string]string{"approved": "approved", "rejected": "rejected", "superseded": "superseded by another decision"},
		actions: map[string]string{
			"auth.mfa_enroll":                "A second factor (TOTP) was set up for your account",
			"auth.mfa_remove":                "The second factor of your account was removed",
			"auth.recovery_codes_regenerate": "New recovery codes were created for your account",
			"user.mfa_reset":                 "An administrator reset the second factor of your account",
			"auth.password_change":           "Your password was changed",
			"user.password_set":              "A new password was set for your account by an administrator",
		},
		labels:  map[string]string{"finding": "Finding", "product": "Product", "severity": "Severity", "open": "Open in TriageX:"},
		objects: map[string]string{"asset": "the asset %s", "product": "the product %s", "team": "the team %s"},
		intel: map[string]string{
			"kev.stale":             "The CISA KEV catalog in TriageX is %d days old. It is still used, but new known exploited vulnerabilities are missing until a new catalog is loaded.",
			"epss.stale":            "The EPSS scores in TriageX are %d days old. They are still used; load a current file or check the download.",
			"kev.download_failing":  "The daily download of the CISA KEV catalog has failed for %d days. The settings page shows the error.",
			"epss.download_failing": "The daily download of the EPSS scores has failed for %d days. The settings page shows the error.",
		},
	},
	LocaleGerman: {
		prefix:      "[TriageX] ",
		greeting:    "Hallo %s,",
		footer:      "Sie erhalten diese E-Mail aufgrund Ihrer Benachrichtigungseinstellungen in TriageX. Ändern Sie sie auf Ihrer Kontoseite:",
		minimalBody: "In TriageX gibt es etwas Neues für Sie.",
		subjects: map[Kind]string{
			KindMention:          "Sie wurden in einem Kommentar erwähnt",
			KindAssigned:         "Ihnen wurden Findings zugewiesen",
			KindProposalWaiting:  "Ein Vorschlag wartet auf Ihre Freigabe",
			KindProposalDecided:  "Über Ihren Vorschlag wurde entschieden",
			KindHeldWaiting:      "Zurückgehaltene Behebungen warten auf Bestätigung",
			KindSLADueSoon:       "Findings werden bald fällig",
			KindSLAOverdue:       "Findings sind überfällig",
			KindRiskExpiring:     "Risikoakzeptanzen laufen bald ab",
			KindVersionEOL:       "Eine Version wurde auf End of Life gesetzt",
			KindArchived:         "Findings zählen wegen einer Archivierung nicht mehr",
			KindVersionArchived:  "Versionen mit offenen Findings wurden automatisch archiviert",
			KindAccountsDisabled: "Inaktive Single-Sign-on-Konten wurden deaktiviert",
			KindIntelProblem:     "Schwachstelleninformationen brauchen Aufmerksamkeit",
			KindAccountSecurity:  "Ihr Konto wurde geändert",
		},
		lines: map[Kind]string{
			KindMention:          "%[1]s hat Sie in einem Kommentar zu einem Finding erwähnt.",
			KindAssigned:         "%[1]s hat Ihnen %[2]d Finding(s) zugewiesen.",
			KindProposalWaiting:  "%[1]s hat eine Triage-Änderung vorgeschlagen, die Sie freigeben oder ablehnen können (%[2]d).",
			KindProposalDecided:  "Ihr Vorschlag wurde %[3]s.",
			KindHeldWaiting:      "Ein Scan hat %[4]d Behebung(en) zurückgehalten; jemand muss sie bestätigen oder verwerfen.",
			KindSLADueSoon:       "%[2]d Finding(s) werden bald fällig.",
			KindSLAOverdue:       "%[2]d Finding(s) sind überfällig.",
			KindRiskExpiring:     "%[2]d Risikoakzeptanz(en) laufen innerhalb von 7 Tagen ab.",
			KindVersionEOL:       "%[1]s hat die Version %[5]s von %[6]s auf End of Life gesetzt: Ihre Findings haben keine Fristen mehr.",
			KindArchived:         "%[1]s hat %[11]s archiviert: %[8]d Finding(s), davon %[12]d überfällig, zählen nicht mehr in SLAs und Dashboards.",
			KindVersionArchived:  "%[2]d Version(en) ohne aktuellen Scan wurden automatisch archiviert: %[8]d offene(s) Finding(s) zählen nicht mehr in SLAs und Dashboards.",
			KindAccountsDisabled: "%[2]d Konto/Konten wurden deaktiviert, weil sich seit %[9]d Tagen niemand per Single Sign-on daran angemeldet hat. Die nächste Single-Sign-on-Anmeldung aktiviert ein Konto wieder.",
			KindIntelProblem:     "%[10]s",
			KindAccountSecurity:  "%[7]s. Wenn Sie das nicht waren, wenden Sie sich sofort an Ihre Administration.",
		},
		digestSubject: "Ihre tägliche Zusammenfassung",
		digestItem: map[Kind]string{
			KindProposalWaiting: "%d Vorschlag/Vorschläge warten auf Freigabe",
			KindHeldWaiting:     "%d Scan(s) mit zurückgehaltenen Behebungen",
			KindSLADueSoon:      "%d Finding(s) bald fällig",
			KindSLAOverdue:      "%d Finding(s) überfällig geworden",
			KindRiskExpiring:    "%d Risikoakzeptanz(en) laufen innerhalb von 7 Tagen ab",
			KindMention:         "%d Erwähnung(en)",
			KindAssigned:        "%d Ihnen zugewiesene(s) Finding(s)",
			KindProposalDecided: "%d Ihrer Vorschläge entschieden",
			KindVersionEOL:      "%d Version(en) auf End of Life gesetzt",
			KindArchived:        "%d archivierte(s) Asset(s), Produkt(e) oder Team(s), deren Findings nicht mehr zählen",
			KindVersionArchived: "%d Version(en) mit offenen Findings automatisch archiviert",
		},
		outcomes: map[string]string{"approved": "freigegeben", "rejected": "abgelehnt", "superseded": "durch eine andere Entscheidung ersetzt"},
		actions: map[string]string{ //nolint:gosec // G101: audit action names, not credentials.
			"auth.mfa_enroll":                "Für Ihr Konto wurde ein zweiter Faktor (TOTP) eingerichtet",
			"auth.mfa_remove":                "Der zweite Faktor Ihres Kontos wurde entfernt",
			"auth.recovery_codes_regenerate": "Für Ihr Konto wurden neue Wiederherstellungscodes erstellt",
			"user.mfa_reset":                 "Eine Administratorin oder ein Administrator hat den zweiten Faktor Ihres Kontos zurückgesetzt",
			"auth.password_change":           "Ihr Passwort wurde geändert",
			"user.password_set":              "Für Ihr Konto wurde von der Administration ein neues Passwort gesetzt",
		},
		labels:  map[string]string{"finding": "Finding", "product": "Produkt", "severity": "Schweregrad", "open": "In TriageX öffnen:"},
		objects: map[string]string{"asset": "das Asset %s", "product": "das Produkt %s", "team": "das Team %s"},
		intel: map[string]string{
			"kev.stale":             "Der CISA-KEV-Katalog in TriageX ist %d Tage alt. Er wird weiter verwendet, aber neue bekannt ausgenutzte Schwachstellen fehlen, bis ein neuer Katalog geladen wird.",
			"epss.stale":            "Die EPSS-Werte in TriageX sind %d Tage alt. Sie werden weiter verwendet; laden Sie eine aktuelle Datei oder prüfen Sie den Download.",
			"kev.download_failing":  "Der tägliche Download des CISA-KEV-Katalogs schlägt seit %d Tagen fehl. Die Einstellungsseite zeigt den Fehler.",
			"epss.download_failing": "Der tägliche Download der EPSS-Werte schlägt seit %d Tagen fehl. Die Einstellungsseite zeigt den Fehler.",
		},
	},
}

// catalog returns the texts of locale, English for unknown locales.
func catalog(locale string) texts {
	if t, ok := catalogs[locale]; ok {
		return t
	}
	return catalogs[LocaleEnglish]
}

// render returns the subject and plain-text body of m for a person called name.
func (r renderer) render(m *message, name string) (subject, body string) {
	t := catalog(m.Locale)
	var b strings.Builder
	fmt.Fprintf(&b, t.greeting+"\n\n", name)
	if m.Kind == KindDigest {
		subject = t.prefix + t.digestSubject
		r.renderDigest(&b, m, t)
	} else {
		subject = t.prefix + t.subjects[m.Kind]
		r.renderEvent(&b, m, t)
	}
	fmt.Fprintf(&b, "\n-- \n%s\n%s\n", t.footer, r.link("/account"))
	return subject, b.String()
}

func (r renderer) renderEvent(b *strings.Builder, m *message, t texts) {
	link := r.eventLink(m)
	if r.minimal && m.Kind != KindAccountSecurity {
		fmt.Fprintf(b, "%s\n\n%s\n%s\n", t.minimalBody, t.labels["open"], link)
		return
	}
	p := m.Params
	action := t.actions[p.Action]
	if action == "" {
		action = t.subjects[KindAccountSecurity]
	}
	actor := p.Actor
	if actor == "" {
		actor = "TriageX"
	}
	var intel string
	if format, ok := t.intel[p.Intel+"."+p.Problem]; ok {
		intel = fmt.Sprintf(format, p.Days)
	}
	var object string
	if format, ok := t.objects[p.Object]; ok {
		object = fmt.Sprintf(format, map[string]string{"asset": p.Asset, "product": p.Product, "team": p.Team}[p.Object])
	}
	fmt.Fprintf(b, t.lines[m.Kind]+"\n", actor, max(m.Count, 1), t.outcomes[p.Outcome], p.Held, p.Version, p.Asset, action, p.Open, p.Days, intel, object, p.Overdue)
	if m.Count <= 1 && p.Title != "" {
		fmt.Fprintf(b, "\n%s: %s\n", t.labels["finding"], p.Title)
		if p.Severity != "" {
			fmt.Fprintf(b, "%s: %s\n", t.labels["severity"], p.Severity)
		}
	}
	if p.Product != "" {
		fmt.Fprintf(b, "%s: %s\n", t.labels["product"], p.Product)
	}
	fmt.Fprintf(b, "\n%s\n%s\n", t.labels["open"], link)
}

func (r renderer) renderDigest(b *strings.Builder, m *message, t texts) {
	if r.minimal {
		fmt.Fprintf(b, "%s\n\n%s\n%s\n", t.minimalBody, t.labels["open"], r.link("/"))
		return
	}
	for _, p := range m.Digest {
		fmt.Fprintf(b, "%s\n", p.Product)
		for _, k := range sortedKinds(p.Items) {
			fmt.Fprintf(b, "  - "+t.digestItem[k]+"\n", p.Items[k])
		}
		fmt.Fprintf(b, "  %s\n\n", r.link("/findings?product="+strconv.FormatInt(p.ProductID, 10)))
	}
}

// sortedKinds returns the kinds of items in the order of Kinds.
func sortedKinds(items map[Kind]int) []Kind {
	out := make([]Kind, 0, len(items))
	for k := range items {
		out = append(out, k)
	}
	order := map[Kind]int{}
	for i, k := range Kinds {
		order[k] = i
	}
	sort.Slice(out, func(i, j int) bool { return order[out[i]] < order[out[j]] })
	return out
}

// eventLink is the page of an event's subject.
func (r renderer) eventLink(m *message) string {
	p := m.Params
	switch {
	case m.Kind == KindAccountSecurity:
		return r.link("/account")
	case m.Kind == KindAccountsDisabled:
		return r.link("/users?disabled=sso_inactive")
	case m.Kind == KindIntelProblem:
		return r.link("/vulnerability-intelligence")
	case m.Kind == KindArchived && p.AssetID != 0:
		return r.link("/assets/" + strconv.FormatInt(p.AssetID, 10))
	case m.Kind == KindArchived && p.TeamID != 0:
		return r.link("/teams/" + strconv.FormatInt(p.TeamID, 10))
	case m.Kind == KindProposalWaiting && m.Count > 1:
		return r.link("/proposals")
	case m.Kind == KindAssigned && m.Count > 1:
		return r.link("/findings?assignee=me")
	case m.Kind == KindHeldWaiting && p.ScanID != 0:
		return r.link("/scans/" + strconv.FormatInt(p.ScanID, 10))
	case m.FindingID != 0:
		return r.link("/findings/" + strconv.FormatInt(m.FindingID, 10))
	case m.ProductID != 0:
		return r.link("/products/" + strconv.FormatInt(m.ProductID, 10))
	default:
		return r.link("/")
	}
}

// link returns the absolute URL of a path of the UI.
func (r renderer) link(path string) string {
	u, err := url.Parse(r.publicURL + path)
	if err != nil {
		return r.publicURL
	}
	return u.String()
}
