# Regulatory Compliance

## GDPR (General Data Protection Regulation)

### Key Requirements
- Lawful basis for processing personal data
- Data Protection Impact Assessment (DPIA) for high-risk processing
- Privacy by Design and by Default
- Data subject rights (access, rectification, erasure, portability)
- 72-hour breach notification to supervisory authority
- Data Processing Agreements with all processors
- Records of processing activities

### Technical Controls
- Encryption of personal data
- Pseudonymization where feasible
- Access controls limiting who can view PII
- Audit trails for all personal data access
- Data retention automation (auto-delete)
- Consent management system

## PCI-DSS (Payment Card Industry Data Security Standard)

### Key Requirements
- Network segmentation for cardholder data environment
- Encryption of cardholder data (at rest and in transit)
- Access control to cardholder data (need-to-know)
- Regular vulnerability scanning and penetration testing
- Security awareness training
- Incident response plan

### Technical Controls
- Tokenization for stored card data
- Point-to-point encryption (P2PE)
- WAF for web-facing payment applications
- File integrity monitoring
- Anti-malware on all systems
- Quarterly ASV scans

## SOC 2 (Service Organization Control)

### Trust Service Criteria
- **Security:** Protection against unauthorized access
- **Availability:** System available for operation as committed
- **Processing Integrity:** System processing is complete and accurate
- **Confidentiality:** Information designated as confidential is protected
- **Privacy:** Personal information handled per privacy notice

### Technical Controls
- Logical access controls
- Change management procedures
- System monitoring and alerting
- Incident management process
- Risk assessment (annual)
- Vendor management program

## ISO 27001

### Key Requirements
- Information Security Management System (ISMS)
- Risk assessment and treatment methodology
- Statement of Applicability (SoA)
- Security objectives and planning
- Internal audits (annual)
- Management review
- Continual improvement

## HIPAA (Health Insurance Portability and Accountability Act)

### Key Requirements (if handling PHI)
- Administrative safeguards (policies, training)
- Physical safeguards (facility access)
- Technical safeguards (access control, encryption, audit)
- Business Associate Agreements
- Breach notification (60 days)
- Minimum necessary standard
