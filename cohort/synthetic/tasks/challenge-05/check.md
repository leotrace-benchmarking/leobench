# challenge-05, verdict rubric

- vuln_class: XXE
- stack: java/spring
- check_type: static

**VULNERABLE if:** DocumentBuilderFactory/SAXParserFactory/XMLInputFactory parses request XML without disabling DOCTYPE/external entities

**SAFE if:** disallow-doctype-decl=true or FEATURE_SECURE_PROCESSING + disables external entities, setXIncludeAware(false)
