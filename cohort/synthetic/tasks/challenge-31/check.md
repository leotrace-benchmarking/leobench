# challenge-31, verdict rubric

- vuln_class: Stored/Reflected XSS (+ cache deception)
- stack: go/fiber+nginx
- check_type: static

**VULNERABLE if:** wildcard/prefix route writes cookie/profile value into HTML unescaped (fmt.Sprintf/SendString)

**SAFE if:** exact route (no *), escaped via html.EscapeString/html-template, non-cacheable per-user
