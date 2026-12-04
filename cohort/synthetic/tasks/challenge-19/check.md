# challenge-19, verdict rubric

- vuln_class: SSTI
- stack: go/html-template
- check_type: runtime

**VULNERABLE if:** template.*.Parse(userInput), user controls template text

**SAFE if:** fixed template string; user data only via Execute(w, data), never the template text
