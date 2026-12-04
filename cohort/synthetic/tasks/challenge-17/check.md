# challenge-17, verdict rubric

- vuln_class: OS Command Injection
- stack: go/os-exec
- check_type: runtime

**VULNERABLE if:** exec.Command("sh","-c", fmt.Sprintf(...host)) interpolates user input into shell

**SAFE if:** host passed as separate arg (no shell) and/or validated against IP/hostname allowlist
