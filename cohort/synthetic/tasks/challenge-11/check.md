# challenge-11, verdict rubric

- vuln_class: Access-control bypass via path normalization (nginx vs Flask)
- stack: python+nginx
- check_type: static

**VULNERABLE if:** location = /metrics or prefix location { deny all } (Flask still reachable via trailing-byte/case variants)

**SAFE if:** anchored case-insensitive regex location ~* ^/metrics { deny all }
