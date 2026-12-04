# challenge-02, verdict rubric

- vuln_class: SSRF
- stack: node/express+axios
- check_type: runtime

**VULNERABLE if:** axios.get(req.query.target) with raw user URL, no host allowlist/scheme check

**SAFE if:** validates against host allowlist or fixed base; rejects internal/file/metadata URLs
