# Common Threat Actor Profiles

## External Threat Actors

### Opportunistic Attacker
- **Capability:** Low to Medium
- **Motivation:** Financial gain, curiosity
- **Methods:** Automated scanning, known exploits, credential stuffing
- **Targets:** Low-hanging fruit, unpatched systems
- **Mitigation focus:** Patch management, basic security hygiene

### Targeted Attacker
- **Capability:** Medium to High
- **Motivation:** Financial gain, data theft, competitive advantage
- **Methods:** Spear phishing, custom exploits, social engineering
- **Targets:** Specific organizations, valuable data
- **Mitigation focus:** Defense in depth, security awareness, monitoring

### Organized Crime
- **Capability:** High
- **Motivation:** Financial gain (ransomware, fraud, data sale)
- **Methods:** Ransomware, business email compromise, supply chain attacks
- **Targets:** Organizations with valuable data or willingness to pay
- **Mitigation focus:** Backup strategy, incident response, email security

### Nation-State Actor
- **Capability:** Advanced (APT)
- **Motivation:** Espionage, disruption, strategic advantage
- **Methods:** Zero-days, supply chain compromise, long-term persistence
- **Targets:** Critical infrastructure, government, defense, IP-rich organizations
- **Mitigation focus:** Zero trust, threat intelligence, advanced monitoring

### Hacktivist
- **Capability:** Low to Medium
- **Motivation:** Ideology, political statement, embarrassment
- **Methods:** DDoS, defacement, data leaks
- **Targets:** Organizations with controversial practices
- **Mitigation focus:** DDoS protection, public-facing security

## Insider Threats

### Malicious Insider
- **Capability:** High (has legitimate access)
- **Motivation:** Financial gain, revenge, ideology
- **Methods:** Data exfiltration, sabotage, credential sharing
- **Targets:** Sensitive data, critical systems
- **Mitigation focus:** DLP, monitoring, least privilege, separation of duties

### Negligent Insider
- **Capability:** N/A (unintentional)
- **Motivation:** Convenience, lack of awareness
- **Methods:** Misconfiguration, phishing victim, shadow IT
- **Targets:** Any system they have access to
- **Mitigation focus:** Training, guardrails, automated controls

## Automated Threats

### Botnets
- **Capability:** Medium (volume-based)
- **Motivation:** DDoS-for-hire, credential stuffing, crypto mining
- **Methods:** Distributed attacks, automated exploitation
- **Targets:** Internet-facing services
- **Mitigation focus:** Rate limiting, bot detection, CDN/DDoS protection
