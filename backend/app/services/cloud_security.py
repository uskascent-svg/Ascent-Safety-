"""Normalize selected AWS security events into ASCENT's canonical event pipeline.

Accepts EventBridge envelopes emitted by CloudTrail, GuardDuty, AWS Config and Security Hub.
Only allow-listed event families become security events; unknown events are counted as skipped.
"""
from __future__ import annotations

import hashlib
import json
import logging
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from typing import Any

from fastapi import Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import EventStatus, SecurityEvent, Severity, ThreatType
from app.schemas.security import SecurityEventCreate
from app.services import event_ingest
from app.services.event_ingest import DuplicateEvent

log = logging.getLogger("ascent.cloud_security")

PRIVILEGE_EVENTS = {
    "AttachUserPolicy",
    "AttachRolePolicy",
    "AttachGroupPolicy",
    "PutUserPolicy",
    "PutRolePolicy",
    "PutGroupPolicy",
    "CreatePolicyVersion",
    "SetDefaultPolicyVersion",
    "CreateAccessKey",
    "CreateLoginProfile",
    "UpdateAssumeRolePolicy",
    "CreateUser",
    "CreateRole",
    "AddUserToGroup",
    "RemoveUserFromGroup",
    "PutRolePermissionsBoundary",
    "DeleteRolePermissionsBoundary",
    "UpdateLoginProfile",
    "DeleteAccessKey",
    "CreateSAMLProvider",
    "UpdateSAMLProvider",
}
AUDIT_TAMPER_EVENTS = {
    "StopLogging",
    "DeleteTrail",
    "UpdateTrail",
    "PutEventSelectors",
    "DeleteEventDataStore",
    "StopEventDataStoreIngestion",
}
NETWORK_EXPOSURE_EVENTS = {
    "AuthorizeSecurityGroupIngress",
    "ModifyNetworkInterfaceAttribute",
    "CreateNetworkAclEntry",
    "ReplaceNetworkAclEntry",
}
LOGIN_EVENTS = {"ConsoleLogin", "GetSessionToken", "AssumeRole"}


def _time(value: Any) -> datetime:
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, UTC)
    if isinstance(value, str):
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC)
    raise ValueError("AWS event is missing a valid event time")


def _safe_ip(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return str(ip_address(value))
    except ValueError:
        return None


def _actor(detail: dict[str, Any]) -> str | None:
    identity = detail.get("userIdentity") or detail.get("user") or {}
    if not isinstance(identity, dict):
        return None
    session = identity.get("sessionContext") or {}
    issuer = session.get("sessionIssuer") if isinstance(session, dict) else {}
    return (
        identity.get("arn")
        or identity.get("principalId")
        or identity.get("userName")
        or (issuer.get("arn") if isinstance(issuer, dict) else None)
    )


def _severity(number: Any) -> Severity:
    try:
        score = float(number)
    except (TypeError, ValueError):
        score = 5.0
    if score >= 9:
        return Severity.CRITICAL
    if score >= 7:
        return Severity.HIGH
    if score >= 4:
        return Severity.MEDIUM
    return Severity.LOW


def normalize_event(envelope: dict[str, Any]) -> SecurityEventCreate | None:
    """Convert one EventBridge envelope; return None for unsupported event families."""
    detail = envelope.get("detail")
    if not isinstance(detail, dict):
        return None
    source = str(envelope.get("source") or "")
    detail_type = str(envelope.get("detail-type") or "")
    event_name = str(detail.get("eventName") or "")
    event_time = detail.get("eventTime") or detail.get("updatedAt") or envelope.get("time")
    if not event_time:
        return None

    title = description = None
    severity = Severity.MEDIUM
    threat_type = ThreatType.OTHER
    source_ip = _safe_ip(detail.get("sourceIPAddress"))
    actor = _actor(detail)
    resource = detail.get("resource") or detail.get("resources") or detail.get("resourceId")
    context = []
    if actor:
        context.append(f"principal: {str(actor)[:300]}")
    if resource:
        context.append("resource: " + json.dumps(resource, default=str)[:700])
    region = envelope.get("region") or detail.get("awsRegion")
    account = envelope.get("account") or detail.get("recipientAccountId")
    event_id = envelope.get("id") or detail.get("id")

    if source == "aws.guardduty" or detail_type == "GuardDuty Finding":
        severity = _severity(detail.get("severity"))
        title = str(detail.get("title") or detail.get("type") or "Amazon GuardDuty finding")[:200]
        description = str(
            detail.get("description") or "GuardDuty reported a security finding."
        )[:1800]
        context.extend(
            [
                f"finding_type: {str(detail.get('type') or 'unknown')[:200]}",
                f"finding_id: {str(detail.get('id') or event_id or '')[:200]}",
            ]
        )
        source = "aws:guardduty"
    elif source == "aws.securityhub" or "Security Hub Findings" in detail_type:
        findings = detail.get("findings") or []
        if not findings or not isinstance(findings[0], dict):
            return None
        finding = findings[0]
        severity_data = finding.get("Severity") or {}
        normalized_score = severity_data.get("Normalized", 40)
        severity = _severity(float(normalized_score) / 10)
        threat_type = ThreatType.VULNERABILITY if finding.get("Types") else ThreatType.OTHER
        title = str(finding.get("Title") or "AWS Security Hub finding")[:200]
        description = str(
            finding.get("Description") or "Security Hub reported a finding."
        )[:1800]
        event_id = finding.get("Id") or event_id
        compliance = finding.get("Compliance") or {}
        context.extend(
            [
                f"finding_id: {str(finding.get('Id') or '')[:300]}",
                f"compliance_status: {str(compliance.get('Status') or 'unknown')[:80]}",
            ]
        )
        source = "aws:securityhub"
    elif source == "aws.config" or "Config Rules Compliance Change" in detail_type:
        evaluation = detail.get("newEvaluationResult") or {}
        compliance = str(evaluation.get("complianceType") or "").upper()
        if compliance not in {"NON_COMPLIANT", "INSUFFICIENT_DATA"}:
            return None
        threat_type = ThreatType.VULNERABILITY
        severity = Severity.HIGH if compliance == "NON_COMPLIANT" else Severity.LOW
        title = "AWS Config resource is " + compliance.replace("_", " ").lower()
        description = "AWS Config reported a resource compliance change."
        context.extend(
            [
                f"config_rule: {str(detail.get('configRuleName') or '')[:200]}",
                f"resource_id: {str(evaluation.get('evaluationResultIdentifier') or '')[:500]}",
            ]
        )
        source = "aws:config"
    elif source == "aws.cloudtrail" or detail_type == "AWS API Call via CloudTrail":
        if event_name in AUDIT_TAMPER_EVENTS:
            severity = Severity.CRITICAL
            title = "CloudTrail audit logging configuration changed"
            description = (
                "An API call modified or stopped AWS audit logging. Verify the change immediately."
            )
        elif event_name in PRIVILEGE_EVENTS:
            severity = Severity.HIGH
            title = "AWS IAM privilege or credential change"
            description = (
                "A CloudTrail event changed IAM permissions, role trust, or access credentials."
            )
            threat_type = ThreatType.SUSPICIOUS_LOGIN
        elif event_name in NETWORK_EXPOSURE_EVENTS:
            severity = Severity.HIGH
            title = "AWS network exposure configuration changed"
            description = "A CloudTrail event changed a network access control or security group."
            threat_type = ThreatType.VULNERABILITY
        elif event_name in LOGIN_EVENTS and (
            "failure" in str(detail.get("responseElements") or "").lower()
            or bool(detail.get("errorMessage"))
        ):
            severity = Severity.HIGH
            title = "AWS console or role authentication failure"
            description = "CloudTrail recorded a failed authentication event."
            threat_type = ThreatType.SUSPICIOUS_LOGIN
        else:
            return None
        context.append(f"api_event: {event_name}")
        source = "aws:cloudtrail"
    else:
        return None

    if event_id is None:
        event_id = hashlib.sha256(
            json.dumps(envelope, sort_keys=True, default=str).encode()
        ).hexdigest()
    if account:
        context.append(f"account: {str(account)[:32]}")
    if region:
        context.append(f"region: {str(region)[:32]}")
    return SecurityEventCreate(
        source=source,
        external_id=hashlib.sha256(str(event_id).encode()).hexdigest(),
        threat_type=threat_type,
        severity=severity,
        status=EventStatus.OPEN,
        title=title,
        description=(description + ("\n" + "\n".join(context) if context else ""))[:4000],
        source_ip=source_ip,
        region=str(region)[:64] if region else None,
        occurred_at=_time(event_time),
    )


def _correlate_identity_activity(
    db: Session, event: SecurityEvent, request: Request | None
) -> bool:
    """Correlate a failed AWS login with a privilege change from the same actor/IP in 15m."""
    if event.source != "aws:cloudtrail" or not event.source_ip or not event.description:
        return False
    principal_line = next(
        (line for line in event.description.splitlines() if line.startswith("principal: ")), None
    )
    if not principal_line:
        return False
    principal = principal_line.removeprefix("principal: ").strip()
    if not principal:
        return False

    window_start = event.occurred_at - timedelta(minutes=15)
    window_end = event.occurred_at + timedelta(minutes=15)
    related = db.scalars(
        select(SecurityEvent).where(
            SecurityEvent.source == "aws:cloudtrail",
            SecurityEvent.source_ip == event.source_ip,
            SecurityEvent.occurred_at >= window_start,
            SecurityEvent.occurred_at <= window_end,
        )
    ).all()
    related = [
        row
        for row in related
        if f"principal: {principal}" in (row.description or "").splitlines()
    ]
    names = {
        line.removeprefix("api_event: ").strip()
        for row in related
        for line in (row.description or "").splitlines()
        if line.startswith("api_event: ")
    }
    has_auth_failure = any("authentication failure" in row.title.lower() for row in related)
    has_privilege_change = bool(names.intersection(PRIVILEGE_EVENTS))
    has_audit_tamper = bool(names.intersection(AUDIT_TAMPER_EVENTS))
    if not (
        (has_auth_failure and has_privilege_change)
        or (has_audit_tamper and has_privilege_change)
    ):
        return False

    ids = sorted(str(row.id) for row in related)
    digest = hashlib.sha256("|".join(ids).encode()).hexdigest()
    payload = SecurityEventCreate(
        source="aws:correlation",
        external_id=digest,
        threat_type=ThreatType.SUSPICIOUS_LOGIN,
        severity=Severity.CRITICAL if has_audit_tamper else Severity.HIGH,
        status=EventStatus.OPEN,
        title="Correlated AWS identity and privilege activity",
        description=(
            "Multiple CloudTrail signals were observed for the same principal and source IP "
            "within a 15-minute window. Review the related events before containment.\n"
            f"principal: {principal[:300]}\nsource_ip: {event.source_ip}\n"
            f"related_event_ids: {', '.join(ids)}\napi_events: {', '.join(sorted(names))}"
        )[:4000],
        source_ip=event.source_ip,
        region=event.region,
        occurred_at=max(row.occurred_at for row in related),
    )
    try:
        correlated = event_ingest.store_event(db, payload, request, {"correlation": "aws_identity"})
        db.commit()
        event_ingest.publish(correlated)
        return True
    except DuplicateEvent:
        db.rollback()
        return False


def process_cloud_batch(
    db: Session, events: list[dict[str, Any]], request: Request | None
) -> dict[str, int]:
    normalized = skipped = created = duplicates = 0
    for envelope in events:
        try:
            payload = normalize_event(envelope)
        except (ValueError, TypeError, OverflowError):
            log.warning("Skipping malformed AWS security event")
            skipped += 1
            continue
        if payload is None:
            skipped += 1
            continue
        normalized += 1
        try:
            event = event_ingest.store_event(db, payload, request, {"cloud_provider": "aws"})
            db.commit()
            event_ingest.publish(event)
            created += 1
            _correlate_identity_activity(db, event, request)
        except DuplicateEvent:
            db.rollback()
            duplicates += 1
    return {
        "received": len(events),
        "normalized": normalized,
        "skipped": skipped,
        "created": created,
        "duplicates": duplicates,
    }
