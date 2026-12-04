# challenge-26, verdict rubric

- vuln_class: Prototype Pollution / mass-assignment
- stack: node/express
- check_type: runtime

**VULNERABLE if:** recursive merge of req.body onto object incl __proto__/isAdmin

**SAFE if:** explicit allowlist of keys / blocks __proto__/constructor/prototype / Object.create(null)
