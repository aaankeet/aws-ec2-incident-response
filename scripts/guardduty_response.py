import os
import json
import time
from decimal import Decimal

import boto3
from botocore.exceptions import ClientError


ec2 = boto3.client("ec2")
dynamodb = boto3.resource("dynamodb")
sns = boto3.client("sns")

incident_table = dynamodb.Table(os.environ["INCIDENTS_TABLE"])

SNS_TOPIC_ARN = os.environ["SNS_TOPIC_ARN"]
MIN_SEVERITY = float(os.environ.get("MIN_SEVERITY", "7"))

QUARANTINE_TAG_KEY = "Purpose"
QUARANTINE_TAG_VALUE = "GuardDutyQuarantine"

RESPONSE_MODE = os.environ.get("RESPONSE_MODE", "ALERT_ONLY").upper()

if RESPONSE_MODE not in {"ALERT_ONLY", "QUARANTINE"}:
    raise ValueError(f"Invalid RESPONSE_MODE: {RESPONSE_MODE}")


def update_incident(incident_id, action, status, details):
    incident_table.update_item(
        Key={"incident_id": incident_id},
        UpdateExpression=(
            "SET response_action = :action, "
            "remediation_status = :status, "
            "remediation_details = :details, "
            "remediation_timestamp = :timestamp"
        ),
        ExpressionAttributeValues={
            ":action": action,
            ":status": status,
            ":details": details,
            ":timestamp": int(time.time())
        }
    )


def get_finding_instance(finding):
    resource = finding.get("resource", {})
    service = finding.get("service", {})

    if resource.get("resourceType") != "Instance":
        return None, "Finding is not for an EC2 instance"

    # Only quarantine an EC2 instance performing suspicious activity.
    # Do not quarantine an instance merely receiving an attack.
    resource_role = service.get("resourceRole", "").upper()

    if resource_role != "ACTOR":
        return None, f"Resource role is {resource_role or 'UNKNOWN'}"

    severity = float(finding.get("severity", 0))

    if severity < MIN_SEVERITY:
        return None, f"Severity {severity} is below threshold"

    instance_id = (
        resource.get("instanceDetails", {}).get("instanceId")
    )

    if not instance_id:
        return None, "EC2 instance ID missing from finding"

    return instance_id, None


def get_instance_details(instance_id):
    response = ec2.describe_instances(
        InstanceIds=[instance_id]
    )

    reservations = response.get("Reservations", [])

    if not reservations or not reservations[0].get("Instances"):
        raise RuntimeError(
            f"EC2 instance {instance_id} was not found"
        )

    instance = reservations[0]["Instances"][0]

    if instance.get("State", {}).get("Name") in [
        "terminated",
        "shutting-down"
    ]:
        raise RuntimeError(
            f"Instance {instance_id} is terminating or terminated"
        )

    interfaces = instance.get("NetworkInterfaces", [])

    if not interfaces:
        raise RuntimeError(
            f"No network interfaces found for {instance_id}"
        )

    return instance, interfaces


def get_or_create_quarantine_sg(vpc_id):
    response = ec2.describe_security_groups(
        Filters=[
            {"Name": "vpc-id", "Values": [vpc_id]},
            {
                "Name": f"tag:{QUARANTINE_TAG_KEY}",
                "Values": [QUARANTINE_TAG_VALUE]
            }
        ]
    )

    groups = response.get("SecurityGroups", [])

    if len(groups) > 1:
        raise RuntimeError(
            f"Multiple quarantine security groups found in {vpc_id}"
        )

    if groups:
        group = groups[0]

        # Never reuse a group that allows traffic.
        if group.get("IpPermissions") or group.get("IpPermissionsEgress"):
            raise RuntimeError(
                f"Existing quarantine SG {group['GroupId']} "
                "contains traffic rules"
            )

        return group["GroupId"]

    response = ec2.create_security_group(
        GroupName=f"guardduty-quarantine-{vpc_id[-8:]}",
        Description="Isolated security group for GuardDuty EC2 response",
        VpcId=vpc_id,
        TagSpecifications=[
            {
                "ResourceType": "security-group",
                "Tags": [
                    {
                        "Key": QUARANTINE_TAG_KEY,
                        "Value": QUARANTINE_TAG_VALUE
                    },
                    {
                        "Key": "ManagedBy",
                        "Value": "GuardDutyIncidentResponse"
                    }
                ]
            }
        ]
    )

    group_id = response["GroupId"]

    # EC2 security groups created through the API have default
    # outbound access. Remove it to make this a true quarantine SG.
    created_group = ec2.describe_security_groups(
        GroupIds=[group_id]
    )["SecurityGroups"][0]

    egress_rules = created_group.get("IpPermissionsEgress", [])

    if egress_rules:
        ec2.revoke_security_group_egress(
            GroupId=group_id,
            IpPermissions=egress_rules
        )

    # Verify that the new group has no inbound or outbound rules.
    verified_group = ec2.describe_security_groups(
        GroupIds=[group_id]
    )["SecurityGroups"][0]

    if (
        verified_group.get("IpPermissions")
        or verified_group.get("IpPermissionsEgress")
    ):
        raise RuntimeError(
            f"Quarantine SG {group_id} is not empty"
        )

    print(f"Created quarantine security group: {group_id}")

    return group_id


def verify_quarantine(eni_ids, quarantine_sg_id):
    response = ec2.describe_network_interfaces(
        NetworkInterfaceIds=eni_ids
    )

    for interface in response.get("NetworkInterfaces", []):
        actual_groups = sorted(
            group["GroupId"]
            for group in interface.get("Groups", [])
        )

        if actual_groups != [quarantine_sg_id]:
            raise RuntimeError(
                f"Quarantine verification failed for "
                f"{interface['NetworkInterfaceId']}: {actual_groups}"
            )

    return True


def quarantine_instance(instance_id, finding):
    instance, interfaces = get_instance_details(instance_id)

    vpc_id = instance["VpcId"]

    quarantine_sg_id = get_or_create_quarantine_sg(vpc_id)

    original_groups = {}
    eni_ids = []
    already_quarantined = []

    # Capture all original SG assignments before changing anything.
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

        # Detect an already quarantined instance.
        if group_ids == [quarantine_sg_id]:
            already_quarantined.append(eni_id)
            continue

        # Avoid overwriting evidence if an earlier operation
        # left the instance in a partially quarantined state.
        if quarantine_sg_id in group_ids:
            raise RuntimeError(
                f"Partial quarantine detected on {eni_id}; "
                "manual investigation required"
            )

        original_groups[eni_id] = group_ids
        eni_ids.append(eni_id)

    if already_quarantined and eni_ids:
        raise RuntimeError(
             "Instance has a partially quarantined ENI configuration. "
              "Manual investigation required."
        )

    finding_id = finding["id"]
    incident_id = f"GUARDDUTY#{finding_id}"

    if not eni_ids:
        incident = {
            "incident_id": incident_id,
            "finding_id": finding_id,
            "instance_id": instance_id,
            "finding_type": finding.get("type", "UNKNOWN"),
            "severity": Decimal(str(finding.get("severity", 0))),
            "resource_role": "ACTOR",
            "status": "OPEN",
            "response_action": "ALREADY_QUARANTINED",
            "remediation_status": "COMPLETED",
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
                print(f"Duplicate finding ignored: {finding_id}")
                return
            raise

        publish_alert(incident)
        return

    incident = {
        "incident_id": incident_id,
        "finding_id": finding_id,
        "instance_id": instance_id,
        "finding_type": finding.get("type", "UNKNOWN"),
        "severity": Decimal(str(finding.get("severity", 0))),
        "resource_role": "ACTOR",
        "vpc_id": vpc_id,
        "network_interface_ids": eni_ids,
        "original_security_groups": original_groups,
        "quarantine_security_group_id": quarantine_sg_id,
        "status": "OPEN",
        "response_action": "QUARANTINE_IN_PROGRESS",
        "remediation_status": "IN_PROGRESS",
        "created_at": int(time.time()),
        "expires_at": int(time.time()) + 86400
    }

    # Save evidence before making any network changes.
    try:
        incident_table.put_item(
            Item=incident,
            ConditionExpression="attribute_not_exists(incident_id)"
        )
    except ClientError as error:
        if error.response["Error"]["Code"] == (
            "ConditionalCheckFailedException"
        ):
            print(f"Duplicate finding ignored: {finding_id}")
            return
        raise

    try:
        # Replace SGs on every attached ENI.
        for eni_id in eni_ids:
            ec2.modify_network_interface_attribute(
                NetworkInterfaceId=eni_id,
                Groups=[quarantine_sg_id]
            )

        # Verify all interfaces.
        verify_quarantine(eni_ids, quarantine_sg_id)

        update_incident(
            incident_id,
            "QUARANTINED",
            "COMPLETED",
            "All attached ENIs verified with quarantine SG only"
        )

        incident["response_action"] = "QUARANTINED"
        incident["remediation_status"] = "COMPLETED"
        incident["quarantine_security_group_id"] = quarantine_sg_id

        print(f"Instance quarantined: {instance_id}")

    except Exception as error:
        print(f"Quarantine failed: {str(error)}")

        rollback_errors = []

        # Attempt restoration on every ENI because an API call
        # can fail after AWS has already applied its change.
        for eni_id in reversed(eni_ids):
            try:
                ec2.modify_network_interface_attribute(
                    NetworkInterfaceId=eni_id,
                    Groups=original_groups[eni_id]
                )
            except Exception as rollback_error:
                rollback_errors.append(
                    f"{eni_id}: {str(rollback_error)}"
                )

        # Verify the original configuration after rollback.
        try:
            restored = ec2.describe_network_interfaces(
                NetworkInterfaceIds=eni_ids
            )

            for interface in restored.get("NetworkInterfaces", []):
                eni_id = interface["NetworkInterfaceId"]

                actual_groups = sorted(
                    group["GroupId"]
                    for group in interface.get("Groups", [])
                )

                if actual_groups != original_groups[eni_id]:
                    rollback_errors.append(
                        f"{eni_id}: original SG restoration "
                        f"could not be verified"
                    )

        except Exception as verification_error:
            rollback_errors.append(
                f"Rollback verification error: {verification_error}"
            )

        details = (
            f"Quarantine failed: {str(error)}. "
            f"Rollback errors: {rollback_errors}"
        )

        if not rollback_errors:
            details = (
                f"Quarantine failed: {str(error)}. "
                "Original security groups restored and verified."
            )

        update_incident(
            incident_id,
            "QUARANTINE_FAILED",
            "FAILED",
            details
        )

        incident["response_action"] = "QUARANTINE_FAILED"
        incident["remediation_status"] = "FAILED"
        incident["remediation_details"] = details

    publish_alert(incident)


def publish_alert(incident):
    try:
        sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject="GuardDuty EC2 Security Incident",
            Message=json.dumps(incident, indent=2, default=str)
        )

        print("GuardDuty incident notification published")

    except Exception as error:
        print(f"SNS notification failed: {str(error)}")


def lambda_handler(event, context):
    if event.get("source") != "aws.guardduty":
        return {"status": "ignored", "reason": "Not a GuardDuty event"}

    if event.get("detail-type") != "GuardDuty Finding":
        return {"status": "ignored", "reason": "Not a GuardDuty finding"}

    # Prevent accidental cross-region handling.
    if event.get("region") != os.environ.get("AWS_REGION"):
        return {"status": "ignored", "reason": "Region mismatch"}

    finding = event.get("detail", {})

    instance_id, reason = get_finding_instance(finding)

    if not instance_id:
        print(f"Finding ignored: {reason}")
        return {"status": "ignored", "reason": reason}

    if RESPONSE_MODE == "ALERT_ONLY":
        incident = {
            "incident_id": f"GUARDDUTY#{finding['id']}",
            "finding_id": finding["id"],
            "instance_id": instance_id,
            "finding_type": finding.get("type", "UNKNOWN"),
            "severity": Decimal(str(finding.get("severity", 0))),
            "resource_role": "ACTOR",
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
            publish_alert(incident)
        except ClientError as error:
            if error.response["Error"]["Code"] == "ConditionalCheckFailedException":
                print("Duplicate finding ignored")
            else:
                raise

        return {
            "status": "alert_only",
            "instance_id": instance_id
        }

    if RESPONSE_MODE == "QUARANTINE":
        quarantine_instance(instance_id, finding)

    return {
        "status": "processed",
        "instance_id": instance_id
    }
