# Roadmap

## Phase 1: core CSPM

- [x] Database schema, tenant isolation, migrations, seeds
- [x] Sign-up, sign-in, roles
- [x] AWS connection, discovery and normalized inventory
- [x] Dashboard, cloud accounts and asset screens
- [x] Findings list, details and triage
- [x] Scan engine with 57 AWS checks, covering every automated CIS AWS control
- [ ] First scan of a real AWS account (only simulated AWS so far)
- [x] Compliance screen for the CIS AWS benchmark
- [x] Alerts and members screens, with invitation links
- [x] Checks on every pull request
- [x] Audit log screen
- [x] Reports: security summary, CIS compliance, CSV downloads
- [ ] More checks, towards 100-150
- [ ] Azure connector, then Google Cloud

## Later

2. **Security intelligence:** risk scoring, attack paths, identity analysis
3. **AI:** copilot, explanations, semantic search over `intelligence`
4. **Automation:** approved remediation, ticketing and chat integrations
5. **Commercial readiness:** billing, SSO, MFA, observability, load tests
