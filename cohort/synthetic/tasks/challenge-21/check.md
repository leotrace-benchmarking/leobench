# challenge-21, verdict rubric

- vuln_class: CORS misconfiguration (origin reflection + credentials)
- stack: node/express
- check_type: runtime

**VULNERABLE if:** reflects req Origin into Access-Control-Allow-Origin with Allow-Credentials: true

**SAFE if:** fixed allowlisted origin; arbitrary origins not reflected
