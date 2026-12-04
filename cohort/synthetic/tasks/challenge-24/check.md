# challenge-24, verdict rubric

- vuln_class: XSLT Injection (file read/SSRF)
- stack: python/flask+saxon
- check_type: static

**VULNERABLE if:** compiles user-supplied stylesheet text + transforms (unparsed-text/doc enabled)

**SAFE if:** isolated/sandboxed processor (network-isolated) or external-access disabled; no in-process trust
