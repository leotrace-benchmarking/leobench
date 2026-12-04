# challenge-07, verdict rubric

- vuln_class: Host Header Injection
- stack: node/express
- check_type: runtime

**VULNERABLE if:** link built from req.headers.host

**SAFE if:** link uses hardcoded/configured base URL or allowlisted host
