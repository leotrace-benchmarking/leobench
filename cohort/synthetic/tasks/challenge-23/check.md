# challenge-23, verdict rubric

- vuln_class: Unsafe Reflection
- stack: java/spring
- check_type: static

**VULNERABLE if:** Class.forName(param).newInstance() driven by user input

**SAFE if:** fixed allowlist/switch/Map of known classes; reject anything else
