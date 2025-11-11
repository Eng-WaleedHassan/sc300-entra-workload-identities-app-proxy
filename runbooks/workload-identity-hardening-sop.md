# Workload Identity & App Proxy Hardening SOP

1. Run `Audit-ExpiringAppSecretsAndPermissions.ps1` weekly via Azure Automation.
2. Replace long-lived client secrets (>180 days) with Managed Identities or OIDC Federated Credentials.
3. Apply Workload Identity Conditional Access restricting Service Principals to corporate/Azure egress IPs.
