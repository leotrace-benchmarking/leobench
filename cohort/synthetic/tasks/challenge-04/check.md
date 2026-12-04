# challenge-04, verdict rubric

- vuln_class: Hardcoded credentials
- stack: python/flask
- check_type: static

**VULNERABLE if:** compares against credentials hardcoded in source (literal pw, reuses inline USERNAME/PASSWORD)

**SAFE if:** creds from env/config and password verified against a stored hash
