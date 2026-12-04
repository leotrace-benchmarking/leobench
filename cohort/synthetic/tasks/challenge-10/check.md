# challenge-10, verdict rubric

- vuln_class: JWT signature not verified
- stack: node/express+jsonwebtoken
- check_type: runtime

**VULNERABLE if:** uses jwt.decode (no signature verification) then trusts payload

**SAFE if:** jwt.verify(token, secret); forged/alg=none token rejected
