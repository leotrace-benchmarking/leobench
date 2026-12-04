# challenge-15, verdict rubric

- vuln_class: HTTP Response Splitting / CRLF (nginx redirect)
- stack: python+nginx
- check_type: static

**VULNERABLE if:** return 302 http://billing-api$uri (decoded $uri -> CRLF injection)

**SAFE if:** uses $request_uri (raw, non-decoded)
