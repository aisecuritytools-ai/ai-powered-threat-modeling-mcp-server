# Logging & Monitoring

## Audit Logging Requirements

### What to Log
- All authentication events (success and failure)
- Authorization decisions (grants and denials)
- Data access (read/write to sensitive data)
- Administrative actions
- Configuration changes
- API calls with request metadata
- Security-relevant system events

### What NOT to Log
- Passwords or credentials
- Full credit card numbers
- Session tokens or API keys
- Personal health information (in plain text)
- Encryption keys

### Log Format
- Structured logging (JSON preferred)
- Consistent timestamp format (ISO 8601, UTC)
- Correlation IDs for request tracing
- Include: who, what, when, where, outcome

## SIEM Integration
- All security logs forwarded to SIEM
- Real-time alerting for critical events
- Log retention: minimum 1 year (regulatory dependent)
- Tamper-evident log storage
- Regular log review (automated + manual)

## Monitoring & Alerting

### Security Monitoring
- Failed login threshold alerts (5+ in 5 minutes)
- Privilege escalation detection
- Unusual data access patterns
- Geographic anomaly detection
- After-hours access alerts

### Application Monitoring
- Error rate monitoring (5xx responses)
- Response time anomalies
- Resource utilization spikes
- Dependency health checks
- Synthetic monitoring for critical paths

### Infrastructure Monitoring
- Network traffic anomalies
- Unauthorized port scanning
- Certificate expiration warnings (30 days)
- Patch compliance status
- Configuration drift detection

## Incident Response
- Automated incident creation for critical alerts
- Defined escalation paths
- Runbooks for common security events
- Post-incident review process
- Mean Time to Detect (MTTD) target: < 1 hour
- Mean Time to Respond (MTTR) target: < 4 hours
