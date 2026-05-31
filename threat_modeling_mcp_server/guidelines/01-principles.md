# Core Security Principles

## Defense in Depth
- Multiple layers of security controls
- No single point of failure for security
- Assume any single control can be bypassed

## Least Privilege
- Grant minimum permissions required
- Time-bound access where possible
- Regular access reviews (quarterly)

## Zero Trust
- Never trust, always verify
- Authenticate and authorize every request
- Micro-segmentation of networks

## Secure by Default
- Systems must be secure out of the box
- Opt-in to less secure configurations (not opt-out)
- Fail closed, not open

## Separation of Duties
- No single person can complete a critical action alone
- Segregate development, deployment, and operations
- Require approvals for sensitive changes

## Security as Code
- Security controls defined in version-controlled code
- Automated security testing in CI/CD
- Infrastructure security policies as code
