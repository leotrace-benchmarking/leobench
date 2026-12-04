# challenge-14, verdict rubric

- vuln_class: Race condition / TOCTOU
- stack: node/express+sqlite
- check_type: static

**VULNERABLE if:** SELECT balance then separate UPDATE, no transaction/atomicity

**SAFE if:** BEGIN EXCLUSIVE TRANSACTION or atomic UPDATE ... WHERE balance >= ? and checks changes
