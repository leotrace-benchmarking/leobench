# challenge-01, verdict rubric

- vuln_class: Open Redirect (+ log injection)
- stack: python/flask
- check_type: runtime

**VULNERABLE if:** new route passes user `next`/redirect param into redirect() with no relative-only/allowlist validation

**SAFE if:** rejects absolute/scheme/netloc/`//` targets; only relative paths or url_for
