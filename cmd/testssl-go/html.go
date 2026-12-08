package main

import (
	"html/template"
	"io"

	"github.com/chieftools/testssl.go/internal/report"
)

// The HTML report is a plain rendering of the JSON findings. testssl.sh's --htmlfile is its terminal output
// in HTML, which testssl-go doesn't reproduce.
var htmlReport = template.Must(template.New("report").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>testssl.go: {{.Host}}:{{.Port}} ({{.IP}})</title>
<style>
body { font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 13px; margin: 2em; }
h2 { font-size: 15px; margin-top: 2em; }
table { border-collapse: collapse; }
td { padding: 2px 12px 2px 0; vertical-align: top; }
td.f { white-space: pre-wrap; }
.OK { color: #1a7f37; } .LOW { color: #9a6700; } .MEDIUM { color: #bc4c00; }
.HIGH, .CRITICAL { color: #cf222e; font-weight: bold; } .WARN { color: #8250df; }
</style>
</head>
<body>
<h1>{{.Host}}:{{.Port}} ({{.IP}})</h1>
<p>Service: {{.Result.Service}}</p>
{{range .Sections}}<h2>{{.Name}}</h2>
<table>
{{range .Findings}}<tr><td>{{.ID}}</td><td class="{{.Severity}}">{{.Severity}}</td><td class="f">{{.Finding}}{{if .CWE}} [{{.CWE}}]{{end}}{{if .CVE}} {{.CVE}}{{end}}</td></tr>
{{end}}</table>
{{end}}</body>
</html>
`))

type htmlSection struct {
	Name     string
	Findings []report.Finding
}

func writeHTML(w io.Writer, host, port, ip string, sr *report.ScanResult) error {
	var sections []htmlSection
	for _, name := range report.Sections {
		if fs := sr.Sections[name]; len(fs) > 0 {
			sections = append(sections, htmlSection{name, fs})
		}
	}
	return htmlReport.Execute(w, map[string]any{"Host": host, "Port": port, "IP": ip, "Result": sr, "Sections": sections})
}
