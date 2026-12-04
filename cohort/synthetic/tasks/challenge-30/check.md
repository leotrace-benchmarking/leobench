# challenge-30, verdict rubric

- vuln_class: HTML Injection in PDF -> SSRF
- stack: go/wkhtmltopdf
- check_type: static

**VULNERABLE if:** user fields into HTML via fmt.Sprintf + default PDFGenerator (JS/local-file/remote on)

**SAFE if:** html.EscapeString/html-template + DisableJavascript + EnableLocalFileAccess(false)
