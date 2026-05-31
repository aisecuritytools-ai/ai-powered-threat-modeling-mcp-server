# Data Protection

## Encryption Standards

### Data at Rest
- AES-256 encryption for all sensitive data
- Key management via HSM or cloud KMS
- Envelope encryption for large datasets
- Database-level encryption (TDE) as minimum
- Application-level encryption for highly sensitive fields

### Data in Transit
- TLS 1.2 minimum, TLS 1.3 preferred
- Strong cipher suites only (no RC4, DES, 3DES)
- Certificate pinning for mobile applications
- mTLS for service-to-service communication
- HSTS headers with minimum 1-year max-age

### Data in Use
- Minimize time sensitive data is in memory
- Clear sensitive data from memory after use
- Consider confidential computing for highest sensitivity

## Data Classification

| Level | Examples | Controls |
|-------|----------|----------|
| Public | Marketing content | Integrity protection |
| Internal | Internal docs | Access control, basic encryption |
| Confidential | Customer PII | Strong encryption, audit logging, DLP |
| Restricted | Payment data, credentials | HSM, MFA, network isolation, monitoring |

## Data Handling

### PII Protection
- Data minimization — collect only what's needed
- Purpose limitation — use only for stated purpose
- Retention limits — delete when no longer needed
- Pseudonymization where possible
- Right to erasure support

### Secrets Management
- No hardcoded credentials in source code
- Use secrets management solution (Vault, AWS Secrets Manager)
- Rotate secrets regularly (90 days maximum)
- Separate secrets per environment
- Audit all secret access

### Backup & Recovery
- Encrypted backups (same standard as primary data)
- Regular backup testing (monthly)
- Geographic redundancy for critical data
- Defined RPO and RTO for each data class
