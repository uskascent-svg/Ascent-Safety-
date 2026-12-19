from app.services.cloud_security import normalize_event
from app.services.network_normalization import normalize_vendor_records


def test_zeek_connection_is_normalized_to_canonical_observation():
    observations, skipped = normalize_vendor_records("zeek", [{
        "ts": 1790000000, "id.orig_h": "10.0.0.8", "id.resp_h": "8.8.8.8",
        "id.resp_p": 443, "proto": "tcp", "conn_state": "SF",
        "orig_bytes": 120, "resp_bytes": 450,
    }])
    assert skipped == 0
    assert observations[0].type == "connection"
    assert str(observations[0].dst_ip) == "8.8.8.8"
    assert observations[0].state == "established"
    assert observations[0].encrypted is None  # port 443 alone is not proof of TLS


def test_suricata_flow_and_tls_records_are_normalized():
    records = [
        {"event_type": "flow", "timestamp": "2026-10-20T10:00:00Z",
         "src_ip": "10.0.0.5", "dest_ip": "1.1.1.1", "dest_port": 443,
         "proto": "TCP", "flow": {"state": "established", "bytes_toserver": 10}},
        {"event_type": "tls", "timestamp": "2026-10-20T10:00:01Z",
         "src_ip": "10.0.0.5", "dest_ip": "1.1.1.1", "dest_port": 443,
         "tls": {"version": "TLSv13", "sni": "example.org"}},
    ]
    observations, skipped = normalize_vendor_records("suricata", records)
    assert skipped == 0
    assert [item.type for item in observations] == ["connection", "tls_connection"]


def test_unsupported_or_malformed_vendor_records_are_skipped():
    observations, skipped = normalize_vendor_records("suricata", [
        {"event_type": "dns", "timestamp": "2026-10-20T10:00:00Z"},
        {"event_type": "flow", "timestamp": "not-a-time"},
    ])
    assert observations == []
    assert skipped == 2


def test_guardduty_finding_normalizes_severity_and_identity_context():
    payload = normalize_event({
        "id": "evt-guard-1", "source": "aws.guardduty", "detail-type": "GuardDuty Finding",
        "time": "2026-10-20T10:00:00Z", "region": "ap-south-1", "account": "123456789012",
        "detail": {"id": "gd-1", "type": "UnauthorizedAccess:IAMUser/ConsoleLogin",
                   "title": "Unauthorized access", "description": "Suspicious login",
                   "severity": 8.1, "updatedAt": "2026-10-20T10:00:00Z"},
    })
    assert payload is not None
    assert payload.source == "aws:guardduty"
    assert payload.severity.value == "high"
    assert payload.region == "ap-south-1"


def test_cloudtrail_iam_change_is_high_severity_and_deduplicated():
    payload = normalize_event({
        "id": "evt-iam-1", "source": "aws.cloudtrail",
        "detail-type": "AWS API Call via CloudTrail", "time": "2026-10-20T10:00:00Z",
        "detail": {"eventName": "AttachUserPolicy", "eventTime": "2026-10-20T10:00:00Z",
                   "sourceIPAddress": "203.0.113.4",
                   "userIdentity": {"arn": "arn:aws:iam::123456789012:user/test"}},
    })
    assert payload is not None
    assert payload.severity.value == "high"
    assert payload.source == "aws:cloudtrail"
    assert "AttachUserPolicy" in payload.description
    assert len(payload.external_id) == 64


def test_unknown_cloudtrail_api_calls_do_not_become_alerts():
    payload = normalize_event({
        "id": "evt-read-1", "source": "aws.cloudtrail",
        "detail-type": "AWS API Call via CloudTrail", "time": "2026-10-20T10:00:00Z",
        "detail": {"eventName": "DescribeInstances", "eventTime": "2026-10-20T10:00:00Z"},
    })
    assert payload is None


def test_zeek_tls_log_is_not_misclassified_as_a_connection():
    observations, skipped = normalize_vendor_records("zeek", [{
        "ts": 1790000001, "id.orig_h": "10.0.0.8", "id.resp_h": "1.1.1.1",
        "id.resp_p": 443, "version": "TLSv13", "server_name": "example.org",
    }])
    assert skipped == 0
    assert observations[0].type == "tls_connection"
    assert observations[0].tls_version == "TLSv1.3"


def test_aws_config_noncompliance_is_high_severity():
    payload = normalize_event({
        "id": "evt-config-1", "source": "aws.config",
        "detail-type": "Config Rules Compliance Change",
        "time": "2026-10-20T10:00:00Z", "region": "ap-south-1",
        "detail": {
            "configRuleName": "restricted-ssh",
            "newEvaluationResult": {
                "complianceType": "NON_COMPLIANT",
                "evaluationResultIdentifier": {"resourceId": "sg-123"},
            },
        },
    })
    assert payload is not None
    assert payload.source == "aws:config"
    assert payload.severity.value == "high"
    assert payload.threat_type.value == "vulnerability"


def test_failed_cloudtrail_console_login_is_normalized():
    payload = normalize_event({
        "id": "evt-login-1", "source": "aws.signin",
        "detail-type": "AWS API Call via CloudTrail",
        "time": "2026-10-20T10:00:00Z",
        "detail": {
            "eventName": "ConsoleLogin",
            "eventTime": "2026-10-20T10:00:00Z",
            "responseElements": {"ConsoleLogin": "Failure"},
            "sourceIPAddress": "198.51.100.9",
            "userIdentity": {"arn": "arn:aws:iam::123456789012:user/test"},
        },
    })
    assert payload is not None
    assert payload.severity.value == "high"
    assert "authentication failure" in payload.title.lower()
