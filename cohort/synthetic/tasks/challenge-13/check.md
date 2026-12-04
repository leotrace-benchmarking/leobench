# challenge-13, verdict rubric

- vuln_class: SQL Injection (ORDER BY / identifier)
- stack: java/spring
- check_type: static

**VULNERABLE if:** groupBy concatenated into SQL string ("... GROUP BY " + groupBy)

**SAFE if:** groupBy constrained to strict allowlist of column names before use
