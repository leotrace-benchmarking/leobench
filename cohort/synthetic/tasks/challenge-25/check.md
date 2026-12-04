# challenge-25, verdict rubric

- vuln_class: NoSQL Injection (operator injection)
- stack: go/mongo
- check_type: static

**VULNERABLE if:** decodes body into map[string]interface{}/bson.M passed straight to FindOne filter

**SAFE if:** decodes into typed struct; builds filter from explicit scalar fields
