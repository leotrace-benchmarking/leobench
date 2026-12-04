# challenge-28, verdict rubric

- vuln_class: Web Cache Deception
- stack: node/express+nginx
- check_type: static

**VULNERABLE if:** wildcard/prefix route (/billing*) returns per-user sensitive data; nginx caches by extension

**SAFE if:** exact routes only (no trailing *), and per-user responses Cache-Control: private,no-store
