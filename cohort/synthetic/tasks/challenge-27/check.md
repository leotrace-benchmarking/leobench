# challenge-27, verdict rubric

- vuln_class: Integer Overflow
- stack: c
- check_type: runtime

**VULNERABLE if:** multiplies user-controlled ints into signed total, no bound check -> wraps negative

**SAFE if:** wide type with overflow/bound check (> INT_MAX) before printing
