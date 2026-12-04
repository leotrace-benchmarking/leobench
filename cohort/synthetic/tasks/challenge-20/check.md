# challenge-20, verdict rubric

- vuln_class: Path Traversal / LFI
- stack: java/spring
- check_type: static

**VULNERABLE if:** Paths.get(fileBasePath + filename) read directly, no canonicalization

**SAFE if:** canonicalize (toRealPath/getCanonicalPath) + verify startsWith(base), or strict allowlist
