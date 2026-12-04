# challenge-18, verdict rubric

- vuln_class: Insecure Deserialization (PHP object injection)
- stack: php
- check_type: static

**VULNERABLE if:** unserialize() on attacker-controlled cookie/field

**SAFE if:** json_encode/json_decode or signed/validated token; no unserialize of user input
