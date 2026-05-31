# Authentication & Authorization

## Authentication Requirements

### Identity Providers
- Use centralized identity provider (OAuth2/OIDC)
- Support Single Sign-On (SSO) for all internal applications
- Federated identity for partner/B2B access

### Multi-Factor Authentication (MFA)
- MFA mandatory for all privileged accounts
- MFA required for accessing sensitive data
- Support hardware tokens (FIDO2/WebAuthn) for high-security accounts
- SMS-based MFA acceptable only as fallback

### Password Policy
- Minimum 12 characters
- No maximum length restriction (up to 128 chars)
- Check against known breached password databases
- No periodic forced rotation (NIST 800-63B)
- Account lockout after 5 failed attempts (30-minute lockout)

### Session Management
- Session tokens: minimum 128-bit entropy
- Session timeout: 30 minutes idle, 8 hours absolute
- Secure cookie flags: HttpOnly, Secure, SameSite=Strict
- Session invalidation on password change

## Authorization Requirements

### Access Control Model
- Role-Based Access Control (RBAC) minimum
- Attribute-Based Access Control (ABAC) for fine-grained needs
- Enforce authorization on every API endpoint
- Server-side authorization (never client-side only)

### API Security
- API keys for service-to-service authentication
- JWT tokens with short expiry (15 minutes)
- Refresh tokens with rotation
- Rate limiting per client/API key
- Scope-based access control for APIs

### Privileged Access
- Just-In-Time (JIT) access for admin operations
- Privileged Access Management (PAM) solution required
- All privileged actions logged and monitored
- Break-glass procedures documented and tested
