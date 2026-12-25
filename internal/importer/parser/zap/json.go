package zap

import (
	"context"
	"io"

	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/importer/parser/internal/jsonstream"
)

// jsonMessages are the keys of HTTP messages in "Traditional JSON Plus" reports.
var jsonMessages = []string{"requestHeader", "requestBody", "responseHeader", "responseBody"}

// JSONParser reads ZAP's traditional JSON report.
type JSONParser struct{}

// Format implements parser.Parser.
func (JSONParser) Format() parser.Format { return parser.FormatZAPJSON }

// Parse implements parser.Parser.
func (JSONParser) Parse(ctx context.Context, r io.Reader, emit func(parser.Finding) error) (parser.Report, error) {
	dec := jsonstream.NewFiltered(r, jsonMessages...)
	b := newBuilder(ctx, emit)
	var (
		version text
		sawSite bool
	)
	err := dec.Object(func(key string) error {
		switch key {
		case "@version":
			return dec.Decode(&version)
		case "site":
			sawSite = true
			return dec.Array(func() error { return jsonSite(dec, b) })
		default:
			return dec.Skip()
		}
	})
	if err != nil {
		return parser.Report{}, err
	}
	if err := dec.End(); err != nil {
		return parser.Report{}, err
	}
	if !sawSite && version == "" {
		return parser.Report{}, parser.Errorf(parser.CodeInvalidReport, -1, "not a ZAP JSON report (no site and no @version)")
	}
	b.report.Tools = tool(string(version))
	b.report.HTTPMessages = dec.Dropped()
	return b.report, nil
}

func jsonSite(dec *jsonstream.Decoder, b *builder) error {
	var (
		name    text
		named   bool
		pending []alert // alerts before the site name; ZAP writes the name first
	)
	err := dec.Object(func(key string) error {
		switch key {
		case "@name":
			named = true
			if err := dec.Decode(&name); err != nil {
				return err
			}
			b.target(string(name)) // a site without alerts is a target too
			return nil
		case "alerts":
			return dec.Array(func() error {
				a, err := jsonAlert(dec)
				if err != nil {
					return err
				}
				if !named {
					pending = append(pending, a)
					return nil
				}
				return b.add(string(name), &a)
			})
		default:
			return dec.Skip()
		}
	})
	if err != nil {
		return err
	}
	for i := range pending {
		if err := b.add(string(name), &pending[i]); err != nil {
			return err
		}
	}
	return nil
}

func jsonAlert(dec *jsonstream.Decoder) (alert, error) {
	var a alert
	fields := map[string]*string{
		"pluginid": &a.PluginID, "alertRef": &a.AlertRef, "name": &a.Name, "riskcode": &a.RiskCode,
		"confidence": &a.Confidence, "riskdesc": &a.RiskDesc, "desc": &a.Desc, "solution": &a.Solution,
		"otherinfo": &a.OtherInfo, "reference": &a.Reference, "cweid": &a.CWEID,
	}
	var alertName text
	err := dec.Object(func(key string) error {
		if p, ok := fields[key]; ok {
			var v text
			err := dec.Decode(&v)
			*p = string(v)
			return err
		}
		switch key {
		case "alert":
			return dec.Decode(&alertName)
		case "instances":
			return dec.Array(func() error {
				var in struct {
					URI       text `json:"uri"`
					Method    text `json:"method"`
					Param     text `json:"param"`
					Evidence  text `json:"evidence"`
					OtherInfo text `json:"otherinfo"`
				}
				err := dec.Decode(&in)
				a.Instances = append(a.Instances, instance{
					URI: string(in.URI), Method: string(in.Method), Param: string(in.Param),
					Evidence: string(in.Evidence), OtherInfo: string(in.OtherInfo),
				})
				return err
			})
		default:
			return dec.Skip()
		}
	})
	if a.Name == "" {
		a.Name = string(alertName)
	}
	return a, err
}
