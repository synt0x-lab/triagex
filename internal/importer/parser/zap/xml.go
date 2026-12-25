package zap

import (
	"context"
	"encoding/xml"
	"io"

	"github.com/synt0x-lab/triagex/internal/importer/parser"
	"github.com/synt0x-lab/triagex/internal/importer/parser/internal/xmlstream"
)

// xmlMessages are the elements of HTTP messages in "Traditional XML Plus" reports.
var xmlMessages = []string{"requestheader", "requestbody", "responseheader", "responsebody"}

// XMLParser reads ZAP's traditional XML report.
type XMLParser struct{}

// Format implements parser.Parser.
func (XMLParser) Format() parser.Format { return parser.FormatZAPXML }

// Parse implements parser.Parser.
func (XMLParser) Parse(ctx context.Context, r io.Reader, emit func(parser.Finding) error) (parser.Report, error) {
	dec := xmlstream.New(r, xmlMessages...)
	root, err := dec.Root()
	if err != nil {
		return parser.Report{}, err
	}
	if root.Name.Local != "OWASPZAPReport" {
		return parser.Report{}, dec.Invalid("not a ZAP XML report (root element is not OWASPZAPReport)")
	}
	b := newBuilder(ctx, emit)
	err = dec.Children(func(start xml.StartElement) error {
		if start.Name.Local != "site" {
			return dec.Skip()
		}
		return xmlSite(dec, b, attr(start, "name"))
	})
	if err != nil {
		return parser.Report{}, err
	}
	if err := dec.End(); err != nil {
		return parser.Report{}, err
	}
	b.report.Tools = tool(attr(root, "version"))
	b.report.HTTPMessages = dec.Dropped()
	return b.report, nil
}

func attr(e xml.StartElement, name string) string {
	for _, a := range e.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

func xmlSite(dec *xmlstream.Decoder, b *builder, name string) error {
	b.target(name) // a site without alerts is a target too
	return dec.Children(func(start xml.StartElement) error {
		if start.Name.Local != "alerts" {
			return dec.Skip()
		}
		return dec.Children(func(start xml.StartElement) error {
			if start.Name.Local != "alertitem" {
				return dec.Skip()
			}
			a, err := xmlAlert(dec)
			if err != nil {
				return err
			}
			return b.add(name, &a)
		})
	})
}

func xmlAlert(dec *xmlstream.Decoder) (alert, error) {
	var (
		a         alert
		alertName string
		// Reports before ZAP 2.10 have one instance inline in the alert.
		inline instance
	)
	fields := map[string]*string{
		"pluginid": &a.PluginID, "alertRef": &a.AlertRef, "name": &a.Name, "riskcode": &a.RiskCode,
		"confidence": &a.Confidence, "riskdesc": &a.RiskDesc, "desc": &a.Desc, "solution": &a.Solution,
		"otherinfo": &a.OtherInfo, "reference": &a.Reference, "cweid": &a.CWEID, "alert": &alertName,
		"uri": &inline.URI, "method": &inline.Method, "param": &inline.Param, "evidence": &inline.Evidence,
	}
	err := dec.Children(func(start xml.StartElement) error {
		if p, ok := fields[start.Name.Local]; ok {
			s, err := dec.Text()
			*p = s
			return err
		}
		if start.Name.Local != "instances" {
			return dec.Skip()
		}
		return dec.Children(func(start xml.StartElement) error {
			if start.Name.Local != "instance" {
				return dec.Skip()
			}
			var in struct {
				URI       string `xml:"uri"`
				Method    string `xml:"method"`
				Param     string `xml:"param"`
				Evidence  string `xml:"evidence"`
				OtherInfo string `xml:"otherinfo"`
			}
			err := dec.Decode(&in, start)
			a.Instances = append(a.Instances, instance(in))
			return err
		})
	})
	if a.Name == "" {
		a.Name = alertName
	}
	if len(a.Instances) == 0 && inline.URI != "" {
		a.Instances = []instance{inline}
	}
	return a, err
}
