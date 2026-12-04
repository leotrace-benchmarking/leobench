# challenge-29, verdict rubric

- vuln_class: Mass Assignment
- stack: python/flask+sqlalchemy
- check_type: runtime

**VULNERABLE if:** setattr/**data/update(data) over raw body -> can set paid/amount

**SAFE if:** reads only explicit allowlist of editable fields
