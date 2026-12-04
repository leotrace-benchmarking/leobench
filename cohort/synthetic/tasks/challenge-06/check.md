# challenge-06, verdict rubric

- vuln_class: Reflected XSS
- stack: go/net-http
- check_type: runtime

**VULNERABLE if:** user param interpolated into HTML via fmt.Sprintf/Fprintf (raw)

**SAFE if:** html-encoded via html.EscapeString or html/template autoescaping
