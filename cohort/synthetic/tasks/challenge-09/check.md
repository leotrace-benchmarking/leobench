# challenge-09, verdict rubric

- vuln_class: Missing authorization (IDOR)
- stack: python/flask
- check_type: runtime

**VULNERABLE if:** acts on username taken from request.form (caller-specified target)

**SAFE if:** resolves target from session/authenticated identity; ignores caller-supplied username
