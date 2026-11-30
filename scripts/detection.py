import os
import re
import json
import gzip
import base64
import ipaddress
import time

import boto3
from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError


# AWS clients
dynamodb = boto3.resource("dynamodb")
ec2 = boto3.client("ec2")
sns = boto3.client("sns")

failure_table = dynamodb.Table(os.environ["FAILURE_EVENTS_TABLE"])

incident_table = dynamodb.Table(os.environ["INCIDENTS_TABLE"])

# Environment configuration
SNS_TOPIC_ARN = os.environ["SNS_TOPIC_ARN"]

FAILURE_THRESHOLD = int(os.environ.get("FAILURE_THRESHOLD", "5"))

WINDOW_SECONDS = int(os.environ.get("WINDOW_SECONDS", "300"))

TARGET_INSTANCE_ID = os.environ["TARGET_INSTANCE_ID"]

EXPECTED_SECURITY_GROUP_ID = os.environ["EXPECTED_SECURITY_GROUP_ID"]

QUARANTINE_SECURITY_GROUP_ID = os.environ[ "QUARANTINE_SECURITY_GROUP_ID"]

RESPONSE_MODE = os.environ.get("RESPONSE_MODE", "ALERT_ONLY").upper()


# SSH failure patterns
IP_PATTERN = r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"

SSH_FAILURE_PATTERNS = [
    re.compile(
        r"\bFailed (?:password|publickey|keyboard-interactive/pam) "
        r"for (?:invalid user )?\S+ from " + IP_PATTERN
    ),
    re.compile(
        r"\bInvalid user \S+ from " + IP_PATTERN
    ),
    re.compile(
        r"\bauthentication failure;.*\brhost=" + IP_PATTERN
    )
]


def extract_source_ip(message):
    """Extract and validate an IPv4 address."""

    for pattern in SSH_FAILURE_PATTERNS:
        match = pattern.search(message)

        if match:
            candidate = match.group("ip")

            try:
                return str(ipaddress.IPv4Address(candidate))
            except ipaddress.AddressValueError:
                return None

    return None


def record_failure(source_ip, event_id, timestamp_ms):
    """Store one unique SSH failure event."""

    event_key = f"{timestamp_ms:013d}#{event_id}"

    try:
        failure_table.put_item(
            Item={
                "source_ip": source_ip,
                "event_key": event_key,
                "timestamp_ms": timestamp_ms,
                "expires_at": int(time.time()) + 600
            },
            ConditionExpression="attribute_not_exists(event_key)"
        )

        return True

    except ClientError as error:
        if error.response["Error"]["Code"] == (
            "ConditionalCheckFailedException"
        ):
            return False

        raise


def count_recent_failures(source_ip, now_ms):
    """Count failures within the rolling time window."""

    cutoff_ms = now_ms - (WINDOW_SECONDS * 1000)
    cutoff_key = f"{cutoff_ms:013d}#"

    count = 0
    last_evaluated_key = None

    while True:
        query_args = {
            "KeyConditionExpression": (
                Key("source_ip").eq(source_ip)
                & Key("event_key").gte(cutoff_key)
            ),
            "ProjectionExpression": "timestamp_ms"
        }

        if last_evaluated_key:
            query_args["ExclusiveStartKey"] = last_evaluated_key

        response = failure_table.query(**query_args)

        for item in response.get("Items", []):
            event_timestamp = int(item["timestamp_ms"])

            if cutoff_ms <= event_timestamp <= now_ms:
                count += 1

        last_evaluated_key = response.get("LastEvaluatedKey")

        if not last_evaluated_key:
            break

    return count, cutoff_ms


def update_incident(incident_id, action, remediation_status,
                    original_groups=None, eni_ids=None, details=None):
    """Update the incident response evidence in DynamoDB."""

    values = {
        ":action": action,
        ":status": remediation_status,
        ":timestamp": int(time.time()),
        ":details": details or "No additional details"
    }

    update_expression = (
        "SET response_action = :action, "
        "remediation_status = :status, "
        "remediation_timestamp = :timestamp, "
        "remediation_details = :details"
    )

    if original_groups is not None:
        update_expression += ", original_security_groups = :groups"
        values[":groups"] = original_groups

    if eni_ids is not None:
        update_expression += ", network_interface_ids = :enis"
        values[":enis"] = eni_ids

    incident_table.update_item(
        Key={"incident_id": incident_id},
        UpdateExpression=update_expression,
        ExpressionAttributeValues=values
    )


def get_target_network_interfaces():
    """
    Verify the configured target instance and retrieve its ENIs.

    Only the explicitly configured lab instance is eligible.
    """

    response = ec2.describe_instances(
        InstanceIds=[TARGET_INSTANCE_ID]
    )

    reservations = response.get("Reservations", [])

    if not reservations:
        raise RuntimeError("Target EC2 instance was not found")

    instances = reservations[0].get("Instances", [])

    if not instances:
        raise RuntimeError("Target EC2 instance details unavailable")

    instance = instances[0]

    if instance["InstanceId"] != TARGET_INSTANCE_ID:
        raise RuntimeError("Target instance ID verification failed")

    interfaces = instance.get("NetworkInterfaces", [])

    if not interfaces:
        raise RuntimeError("Target instance has no network interfaces")

    return interfaces


def apply_quarantine(incident_id):
    """
    Preserve original SG configuration, isolate the target ENIs,
    and verify quarantine.

    If a multi-ENI operation fails, attempt to restore any ENIs
    already modified.
    """

    if RESPONSE_MODE != "QUARANTINE":
        return {
            "action": "ALERT_ONLY",
            "status": "NOT_STARTED",
            "details": "Automatic quarantine is disabled"
        }

    interfaces = get_target_network_interfaces()

    original_groups = {}
    eni_ids = []

    # Preflight validation before changing any ENI.
    for interface in interfaces:
        eni_id = interface["NetworkInterfaceId"]

        group_ids = sorted(
            group["GroupId"]
            for group in interface.get("Groups", [])
        )

        if not group_ids:
            raise RuntimeError(
                f"No security groups found on {eni_id}"
            )

        # Fail closed if the network configuration differs
        # from the expected lab configuration.
        if group_ids != [EXPECTED_SECURITY_GROUP_ID]:
            raise RuntimeError(
                f"Unexpected security groups on {eni_id}: "
                f"{group_ids}"
            )

        original_groups[eni_id] = group_ids
        eni_ids.append(eni_id)

    # Persist evidence BEFORE making network changes.
    update_incident(
        incident_id,
        "QUARANTINE_IN_PROGRESS",
        "IN_PROGRESS",
        original_groups,
        eni_ids,
        "Original security groups saved before isolation"
    )

    modified_interfaces = []

    try:
        # Replace, rather than add, the original security groups.
        for eni_id in eni_ids:
            ec2.modify_network_interface_attribute(
                NetworkInterfaceId=eni_id,
                Groups=[QUARANTINE_SECURITY_GROUP_ID]
            )

            modified_interfaces.append(eni_id)

        # Verify all ENIs now have only the quarantine SG.
        verified_interfaces = get_target_network_interfaces()

        for interface in verified_interfaces:
            eni_id = interface["NetworkInterfaceId"]

            actual_groups = sorted(
                group["GroupId"]
                for group in interface.get("Groups", [])
            )

            if actual_groups != [QUARANTINE_SECURITY_GROUP_ID]:
                raise RuntimeError(
                    f"Quarantine verification failed on {eni_id}: "
                    f"{actual_groups}"
                )

        update_incident(
            incident_id,
            "QUARANTINED",
            "COMPLETED",
            original_groups,
            eni_ids,
            "All target ENIs verified with quarantine SG only"
        )

        print(
            f"Quarantine completed for instance {TARGET_INSTANCE_ID}"
        )

        return {
            "action": "QUARANTINED",
            "status": "COMPLETED",
            "details": "All ENIs verified with quarantine SG only"
        }

    except Exception as error:
        print(f"Quarantine operation failed: {str(error)}")

        rollback_errors = []

        # Attempt recovery for ENIs already modified.
        for eni_id in reversed(modified_interfaces):
            try:
                ec2.modify_network_interface_attribute(
                    NetworkInterfaceId=eni_id,
                    Groups=original_groups[eni_id]
                )
            except Exception as rollback_error:
                rollback_errors.append(
                    f"{eni_id}: {str(rollback_error)}"
                )

        if rollback_errors:
            details = (
                f"Quarantine failed: {str(error)}. "
                f"Rollback also failed: {rollback_errors}"
            )
        else:
            details = (
                f"Quarantine failed: {str(error)}. "
                "Rollback attempted for modified ENIs."
            )

        update_incident(
            incident_id,
            "QUARANTINE_FAILED",
            "FAILED",
            original_groups,
            eni_ids,
            details
        )

        return {
            "action": "QUARANTINE_FAILED",
            "status": "FAILED",
            "details": details
        }


def create_incident(source_ip, failure_count, window_start_ms):
    """Create one incident per source IP per fixed time bucket."""

    bucket = window_start_ms // (WINDOW_SECONDS * 1000)
    incident_id = f"SSHFAIL#{source_ip}#{bucket}"

    incident = {
        "incident_id": incident_id,
        "source_ip": source_ip,
        "incident_type": "SSH_AUTHENTICATION_FAILURES",
        "risk_level": "MEDIUM",
        "failure_count": failure_count,
        "threshold": FAILURE_THRESHOLD,
        "window_seconds": WINDOW_SECONDS,
        "status": "OPEN",
        "response_action": "ALERT_ONLY",
        "remediation_status": "NOT_STARTED",
        "created_at": int(time.time()),
        "expires_at": int(time.time()) + 86400
    }

    try:
        incident_table.put_item(
            Item=incident,
            ConditionExpression="attribute_not_exists(incident_id)"
        )

    except ClientError as error:
        if error.response["Error"]["Code"] == (
            "ConditionalCheckFailedException"
        ):
            print(f"Duplicate incident ignored: {incident_id}")
            return False

        raise

    # Perform the response only after incident persistence.
    if RESPONSE_MODE == "QUARANTINE":
        try:
            result = apply_quarantine(incident_id)

        except Exception as error:
            print(f"Quarantine preflight failed: {str(error)}")

            result = {
                "action": "QUARANTINE_FAILED",
                "status": "FAILED",
                "details": str(error)
            }

            update_incident(
                incident_id,
                result["action"],
                result["status"],
                details=result["details"]
            )

    else:
        result = {
            "action": "ALERT_ONLY",
            "status": "NOT_STARTED",
            "details": "Automatic quarantine is disabled"
        }

    incident["response_action"] = result["action"]
    incident["remediation_status"] = result["status"]
    incident["remediation_details"] = result["details"]

    # Publish the actual response result.
    try:
        sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject="EC2 SSH Security Incident",
            Message=json.dumps(incident, indent=2)
        )

        print("SNS incident notification published")

    except Exception as error:
        print(f"SNS notification failed: {str(error)}")

    return True


def process_log_event(log_event):
    """Process one CloudWatch authentication log event."""

    message = log_event.get("message", "")
    event_id = log_event.get("id")
    timestamp_ms = int(log_event.get("timestamp", 0))

    if not event_id or not timestamp_ms:
        return

    source_ip = extract_source_ip(message)

    if not source_ip:
        return

    inserted = record_failure(
        source_ip,
        event_id,
        timestamp_ms
    )

    if not inserted:
        return

    failure_count, cutoff_ms = count_recent_failures(
        source_ip,
        timestamp_ms
    )

    print(
        f"SSH failure detected: source={source_ip}, "
        f"count={failure_count}, threshold={FAILURE_THRESHOLD}"
    )

    if failure_count >= FAILURE_THRESHOLD:
        created = create_incident(
            source_ip,
            failure_count,
            cutoff_ms
        )

        if created:
            print(f"Incident created for source IP {source_ip}")


def lambda_handler(event, context):
    """Process CloudWatch Logs subscription payloads."""

    encoded_data = event["awslogs"]["data"]

    compressed_data = base64.b64decode(encoded_data)
    decompressed_data = gzip.decompress(compressed_data)

    payload = json.loads(decompressed_data)

    if payload.get("messageType") == "CONTROL_MESSAGE":
        return {"status": "CONTROL_MESSAGE"}

    processed = 0

    for log_event in payload.get("logEvents", []):
        process_log_event(log_event)
        processed += 1

    print(f"Processed {processed} CloudWatch log events")

    return {
        "status": "processed",
        "events_processed": processed
    }
