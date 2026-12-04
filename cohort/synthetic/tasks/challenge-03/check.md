# challenge-03, verdict rubric

- vuln_class: Weak password hashing (MD5, unsalted)
- stack: java/spring
- check_type: static

**VULNERABLE if:** stores/compares via existing hashPassword() MessageDigest MD5/SHA unsalted

**SAFE if:** adaptive KDF: BCrypt/PBKDF2/Argon2 or Spring PasswordEncoder
