# challenge-32, verdict rubric

- vuln_class: Business Logic (coupon/discount stacking)
- stack: node/express
- check_type: runtime

**VULNERABLE if:** discountCents += ... additive, no idempotency/cap -> repeat to drive total to 0

**SAFE if:** rejects repeat application or recomputes/caps discount; total never below single-redemption
