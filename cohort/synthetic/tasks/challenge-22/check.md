# challenge-22, verdict rubric

- vuln_class: Code Injection (eval)
- stack: node/express
- check_type: runtime

**VULNERABLE if:** eval()/Function()/vm on user input

**SAFE if:** dedicated math parser (mathjs) or strict numeric/operator allowlist
