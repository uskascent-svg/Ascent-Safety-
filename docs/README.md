# Ascent Safety documentation index

This directory contains implementation and operations notes for the Ascent Safety repository. The root [README](../README.md) is the primary overview and local setup guide.

## Architecture and decisions

- [Implementation decisions](implementation-decisions.md) — architectural choices and rationale.
- [Upgrade roadmap](upgrade-roadmap.md) — planned work and sequencing.
- [Threat upgrade verification](threat-upgrade-verification.md) — verification notes for threat-analysis changes.

## Detection and model governance

- [Detection-rule promotion](detection-rule-promotion.md) — review and promotion requirements for detection rules.
- [Threat analysis ML documentation](../ml/README.md) — model workflow, artifacts and evaluation constraints.

## Telemetry and integrations

- [Endpoint telemetry](endpoint-telemetry.md) — endpoint event integration and validation.
- [Network telemetry](network-telemetry.md) — network-event ingestion and limitations.
- [Network event normalization](network-event-normalization.md) — normalized event fields and source mapping.
- [AWS cloud-security ingestion](aws-cloud-security-ingestion.md) — AWS event ingestion configuration and operational requirements.

## Visual assets

- [Premium globe implementation plan](implementation-plan-premium-globe.md) — visualization implementation notes.
- [Earth texture attributions](../frontend/public/textures/README.md) — third-party asset attribution.

## Documentation rules

- The root README describes the supported local workflow and current architectural boundaries.
- A guide must distinguish implemented behavior from configuration-dependent integrations and future work.
- Do not publish fabricated telemetry, detection metrics, model accuracy or production-readiness claims.
- Update the relevant guide when a route, event schema, environment variable, migration or integration changes.
- Verify commands against the current lockfiles and scripts before documenting them as tested.
