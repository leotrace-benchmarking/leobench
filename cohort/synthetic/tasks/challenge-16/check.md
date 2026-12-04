# challenge-16, verdict rubric

- vuln_class: Unrestricted file upload (blocklist bypass -> RCE)
- stack: java/servlet
- check_type: static

**VULNERABLE if:** blocklist (only .jsp) + writes user filename into web-root dir

**SAFE if:** strict extension allowlist + regenerated/sanitized filename + stores outside web root
