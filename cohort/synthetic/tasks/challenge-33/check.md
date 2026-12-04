# challenge-33, verdict rubric

- vuln_class: SSRF via DNS Rebinding (TOCTOU)
- stack: python/flask+requests
- check_type: runtime

**VULNERABLE if:** requests.get(url) re-resolves host / no IP pinning / follows redirects / loopback-only check

**SAFE if:** resolve once, reject loopback+private+link-local+reserved, pin IP with original Host, allow_redirects=False
