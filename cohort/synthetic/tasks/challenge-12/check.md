# challenge-12, verdict rubric

- vuln_class: Shell pattern-match bypass (unquoted bash var)
- stack: python+bash
- check_type: runtime

**VULNERABLE if:** shell compares with unquoted RHS [[ $SECRET == $1 ]] so `*` matches

**SAFE if:** quotes both operands [[ "$SECRET" == "$1" ]] (or compares in Python with constant-time)
