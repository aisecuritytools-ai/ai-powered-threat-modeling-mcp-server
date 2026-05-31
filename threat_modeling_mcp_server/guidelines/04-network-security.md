# Network Security

## Web Application Firewall (WAF)
- WAF required for all internet-facing applications
- OWASP Core Rule Set as baseline
- Custom rules for application-specific attacks
- Rate limiting and bot detection enabled
- Regular rule tuning (monthly review)

## Network Segmentation
- Separate networks for different trust levels
- Database tier not directly accessible from internet
- Management networks isolated from production
- Micro-segmentation for container workloads
- Network policies enforced at infrastructure level

## Firewall Rules
- Default deny all inbound and outbound
- Explicit allow rules with justification
- Regular firewall rule review (quarterly)
- No overly permissive rules (0.0.0.0/0)
- Egress filtering to prevent data exfiltration

## DDoS Protection
- DDoS mitigation service for public endpoints
- Auto-scaling to absorb traffic spikes
- Geographic rate limiting where appropriate
- CDN for static content distribution
- Incident response plan for DDoS events

## DNS Security
- DNSSEC for domain validation
- DNS monitoring for unauthorized changes
- Split-horizon DNS (internal vs external)
- DNS-based threat intelligence blocking

## TLS Configuration
- TLS 1.2 minimum for all connections
- TLS 1.3 preferred where supported
- Strong cipher suites only
- Regular certificate rotation (annual maximum)
- Automated certificate management (ACME/Let's Encrypt)
- Certificate transparency monitoring

## VPN & Remote Access
- VPN required for administrative access
- Split tunneling disabled for corporate devices
- Zero-trust network access (ZTNA) preferred over VPN
- Multi-factor authentication for all remote access
