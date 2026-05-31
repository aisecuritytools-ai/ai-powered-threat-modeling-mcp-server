# Supply Chain Security

## Dependency Management

### Vulnerability Scanning
- Automated dependency scanning in CI/CD pipeline
- Block builds with critical/high vulnerabilities
- Daily scanning of deployed applications
- SCA (Software Composition Analysis) tool required
- CVE monitoring with automated alerts

### Dependency Policy
- Pin exact versions (no floating ranges)
- Review new dependencies before adoption
- Prefer well-maintained, widely-used packages
- Maximum dependency age: 2 years without update
- License compatibility verification

### Software Bill of Materials (SBOM)
- Generate SBOM for every release (SPDX or CycloneDX format)
- Include transitive dependencies
- Store SBOMs with release artifacts
- SBOM available for security audits

## Container Security
- Base images from approved registry only
- Scan container images before deployment
- No root user in containers
- Read-only file systems where possible
- Minimal base images (distroless/alpine)
- Image signing and verification

## CI/CD Pipeline Security
- Pipeline-as-code (version controlled)
- Signed commits required for production branches
- Branch protection rules enforced
- Secrets injected at runtime (not in code)
- Artifact signing for deployments
- Separation of build and deploy permissions

## Third-Party Risk
- Security assessment for critical vendors
- Data processing agreements (DPA) required
- Regular vendor security reviews (annual)
- Incident notification requirements in contracts
- Exit strategy for critical dependencies
