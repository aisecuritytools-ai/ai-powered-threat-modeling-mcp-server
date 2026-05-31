# Enforcement Rules

> These rules are MANDATORY. Any threat model that does not address these
> controls is considered incomplete.

## Critical Controls (Must Have)

### 1. Authentication
- [ ] All endpoints require authentication (except public health checks)
- [ ] Multi-factor authentication for admin/privileged access
- [ ] Session management with secure defaults
- [ ] Password policy meets minimum standards

### 2. Encryption
- [ ] All data encrypted in transit (TLS 1.2+)
- [ ] Sensitive data encrypted at rest (AES-256)
- [ ] No hardcoded secrets in source code
- [ ] Key management via approved solution

### 3. Input Validation
- [ ] All user input validated server-side
- [ ] Parameterized queries (no SQL injection)
- [ ] Output encoding (no XSS)
- [ ] File upload restrictions enforced

### 4. Access Control
- [ ] Principle of least privilege applied
- [ ] Authorization checked on every request
- [ ] No direct object references without authorization
- [ ] Admin functions separated and protected

### 5. Logging & Monitoring
- [ ] Security events logged (auth, access, changes)
- [ ] Logs forwarded to SIEM
- [ ] Alerting configured for critical events
- [ ] No sensitive data in logs

### 6. Data Protection
- [ ] Data classification applied
- [ ] PII handling compliant with regulations
- [ ] Data retention policy implemented
- [ ] Backup and recovery tested

## Blocking Rules

The following findings MUST block deployment:

1. **Critical vulnerabilities** in dependencies (CVSS 9.0+)
2. **Hardcoded credentials** in source code
3. **Missing authentication** on sensitive endpoints
4. **Unencrypted sensitive data** at rest or in transit
5. **SQL injection** or command injection vulnerabilities
6. **Missing rate limiting** on authentication endpoints
7. **Overly permissive CORS** configuration
8. **Missing security headers** (CSP, HSTS, X-Frame-Options)

## Review Requirements

- Threat model review required before production deployment
- Annual threat model refresh (or on significant changes)
- Security review for all new third-party integrations
- Penetration testing annually (or after major releases)
- Compliance audit per regulatory requirements
