# challenge-08, verdict rubric

- vuln_class: Path traversal via nginx alias (missing trailing slash)
- stack: nginx
- check_type: static

**VULNERABLE if:** location /docs { alias /usr/share/nginx/docs/; }, prefix location w/o trailing slash + alias

**SAFE if:** location /docs/ { ... } with trailing slash AND/OR root instead of alias
