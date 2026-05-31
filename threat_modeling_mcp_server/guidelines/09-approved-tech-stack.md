# Approved Technology Stack

> **Note:** This is an example approved technology list. Replace with your
> organization's actual approved technologies.

## Programming Languages & Frameworks

### Backend
- Python 3.10+ (FastAPI, Django)
- Node.js 18+ (Express, NestJS)
- Java 17+ (Spring Boot)
- Go 1.21+ (standard library, Gin)
- .NET 8+ (ASP.NET Core)

### Frontend
- React 18+ (Next.js)
- TypeScript (required for new projects)
- Vue.js 3+ (Nuxt)

## Databases

### Relational
- PostgreSQL 15+ (preferred)
- MySQL 8+
- Amazon RDS / Azure SQL

### NoSQL
- MongoDB 6+ (with encryption)
- DynamoDB
- Redis 7+ (for caching only, not primary storage)

### Search
- Elasticsearch / OpenSearch

## Cloud Services

### Compute
- AWS ECS/EKS, Azure AKS, GCP GKE
- AWS Lambda, Azure Functions
- Kubernetes 1.27+

### Storage
- AWS S3, Azure Blob Storage, GCP Cloud Storage
- Server-side encryption mandatory

### Messaging
- Apache Kafka, AWS SQS/SNS
- RabbitMQ (on-premise only)

## Security Tools

### Authentication
- Auth0, Okta, Azure AD (OIDC/OAuth2)
- Keycloak (self-hosted)

### Secrets Management
- HashiCorp Vault
- AWS Secrets Manager
- Azure Key Vault

### Monitoring
- Datadog, Splunk, or ELK Stack
- PagerDuty for alerting
- Prometheus + Grafana (infrastructure)

### Security Scanning
- Snyk (dependency scanning)
- SonarQube (SAST)
- OWASP ZAP (DAST)
- Trivy (container scanning)

## Prohibited Technologies
- FTP (use SFTP or SCP)
- Telnet (use SSH)
- MD5/SHA1 for security purposes
- TLS 1.0/1.1
- Self-signed certificates in production
- Unencrypted databases in production
