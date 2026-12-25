package cyclonedx

import (
	"encoding/json"
	"strings"

	"github.com/synt0x-lab/triagex/internal/importer/parser"
)

type metadata struct {
	Component rootComponent
}

// rootComponent is metadata.component: what the document describes.
type rootComponent struct {
	BOMRef             string              `json:"bom-ref"`
	Type               string              `json:"type"`
	Name               string              `json:"name"`
	PURL               string              `json:"purl"`
	ExternalReferences []externalReference `json:"externalReferences"`
}

type externalReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type componentFields struct {
	Type     string
	BOMRef   string
	Group    string
	Name     string
	Version  string
	PURL     string
	Licenses licenses
}

// licenses is a component's licenses: entries with a license (id or name) or an
// expression.
type licenses []struct {
	License struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"license"`
	Expression string `json:"expression"`
}

// String returns the expression, else the IDs and names joined with " AND ".
func (ls licenses) String() string {
	var parts []string
	for _, l := range ls {
		if e := strings.TrimSpace(l.Expression); e != "" {
			return e
		}
		for _, s := range []string{l.License.ID, l.License.Name} {
			if s = strings.TrimSpace(s); s != "" {
				parts = append(parts, s)
				break
			}
		}
	}
	return strings.Join(parts, " AND ")
}

type dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

// toolsField is metadata.tools: an array of tools (up to 1.4, deprecated since) or
// an object with components and services (since 1.5).
type toolsField struct {
	list   []tool
	object struct {
		Components []tool `json:"components"`
		Services   []tool `json:"services"`
	}
}

type tool struct {
	Vendor  string `json:"vendor"`
	Group   string `json:"group"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

func (t *toolsField) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '[' {
		return json.Unmarshal(b, &t.list)
	}
	return json.Unmarshal(b, &t.object)
}

// first returns the first tool with a name.
func (t *toolsField) first() (parser.Tool, bool) {
	for _, list := range [][]tool{t.list, t.object.Components, t.object.Services} {
		for _, x := range list {
			if name := strings.TrimSpace(x.Name); name != "" {
				return parser.Tool{Name: name, Version: x.Version}, true
			}
		}
	}
	return parser.Tool{}, false
}

type vulnerability struct {
	ID     string `json:"id"`
	Source struct {
		Name string `json:"name"`
		URL  string `json:"url"`
	} `json:"source"`
	References []struct {
		ID string `json:"id"`
	} `json:"references"`
	Ratings        []rating `json:"ratings"`
	CWEs           []int    `json:"cwes"`
	Description    string   `json:"description"`
	Detail         string   `json:"detail"`
	Recommendation string   `json:"recommendation"`
	Advisories     []struct {
		URL string `json:"url"`
	} `json:"advisories"`
	Analysis struct {
		State         string `json:"state"`
		Justification string `json:"justification"`
		Detail        string `json:"detail"`
	} `json:"analysis"`
	Affects []struct {
		Ref string `json:"ref"`
	} `json:"affects"`
}

type rating struct {
	Source struct {
		Name string `json:"name"`
	} `json:"source"`
	Score    *float64 `json:"score"`
	Severity string   `json:"severity"`
	Method   string   `json:"method"`
	Vector   string   `json:"vector"`
}
