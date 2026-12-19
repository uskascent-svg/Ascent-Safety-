# AWS cloud-security ingestion

## Implemented in this branch

The API exposes `POST /api/cloud-security/events` for AWS EventBridge envelopes. It uses the existing `X-Ingest-Key` authentication boundary and shared event-ingestion service, so accepted findings are persisted, audited, alert-eligible, and published to the existing SSE stream.

Supported event families:

- **CloudTrail** — selected IAM permission/credential changes, audit-trail tampering, network exposure changes, and failed console/role authentication.
- **GuardDuty** — EventBridge GuardDuty Finding events, including severity mapping.
- **AWS Config** — non-compliant and insufficient-data compliance changes.
- **Security Hub** — imported findings, including normalized severity and compliance status.

Unknown event families and unsupported CloudTrail API calls are skipped. This is intentional: ordinary AWS read operations must not become security alerts merely because they appeared in CloudTrail.

The correlation layer looks for a failed authentication event followed by an IAM privilege change, or an IAM privilege change combined with audit-trail tampering, for the same principal and source IP within 15 minutes. It creates a separate correlated event linked by the source event IDs. Correlation requires both principal and source IP; it does not guess missing identity context.

## AWS deployment pattern

Use AWS services as the source of truth and a trusted relay to the ASCENT API:

1. Enable a multi-region CloudTrail trail and management-event delivery.
2. Enable GuardDuty in every in-scope region.
3. Enable AWS Config recording and the required managed/custom rules.
4. Enable Security Hub and configure standards/products that match the account's risk profile.
5. Route the relevant EventBridge event patterns to API Gateway with IAM authorization and a small Lambda relay.
6. Store the ASCENT ingest key in AWS Secrets Manager; have the relay add it as `X-Ingest-Key` over HTTPS. Do not put the key in EventBridge rule payloads, source code, or browser clients.
7. Send bounded batches to `/api/cloud-security/events`; monitor delivery failures, retries, and dead-letter queues.

The current endpoint authenticates with the repository's shared ingest key, not native AWS SigV4. Therefore, put API Gateway IAM authorization in front of the relay and restrict the route at the network layer. Do not expose an unauthenticated EventBridge-to-API path.

## Scope and remaining validation

- This is an ingestion adapter, not an AWS account scanner. It does not assume roles into customer accounts or enumerate IAM/configuration directly.
- The current mapping is an allow-list of event families. Review it against the CloudTrail event names and AWS service versions enabled in the target account.
- Security Hub and GuardDuty findings may contain sensitive identifiers. Confirm retention, access, and redaction requirements before production rollout.
- Validate with sanitized real EventBridge samples from each region. Test delivery retries, duplicate IDs, malformed events, rate limiting, and event-time skew.
- Confirm CloudTrail organization trails, GuardDuty coverage, Config recorders, Security Hub standards, and all-region EventBridge rules independently in AWS. API ingestion alone does not prove these services are enabled.
- A production rollout still needs an AWS integration account, credentials/roles, and end-to-end delivery evidence. No live AWS account was connected or tested by this change.
