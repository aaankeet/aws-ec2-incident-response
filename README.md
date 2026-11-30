# AWS EC2 Attack Simulation, Threat Detection & Automated Incident Response

## Project Overview

This project implements an AWS cloud security monitoring and incident response platform that combines controlled SSH attack simulation, authentication-event detection, Amazon GuardDuty threat detection, and automated incident response capabilities.

The solution demonstrates how security telemetry can be collected, analyzed, classified, and converted into actionable incident records and notifications.

Infrastructure is provisioned using Terraform, while AWS Lambda and Python (Boto3) implement the detection and response logic.

## Objectives

- Simulate controlled SSH authentication attacks against a test EC2 instance.
- Collect SSH authentication logs and forward them to Amazon CloudWatch Logs.
- Detect repeated failed SSH authentication attempts.
- Generate security incidents based on configurable thresholds.
- Integrate Amazon GuardDuty for broader threat detection.
- Process GuardDuty findings using Amazon EventBridge and AWS Lambda.
- Store security incidents in Amazon DynamoDB.
- Send real-time security notifications through Amazon SNS.
- Implement generic EC2 network quarantine logic using security group replacement.
- Apply infrastructure-as-code practices using Terraform.

## Architecture

### Architecture Components

**1. Kali Linux**
- Used as the controlled attack simulation environment.
- Performs manual SSH authentication failure tests against the authorized test EC2 instance.

**2. Amazon EC2**
- Runs Amazon Linux 2023.
- Hosts the test workload.
- Generates SSH authentication logs.
- Uses an EC2 IAM instance profile for CloudWatch log delivery.

**3. Amazon CloudWatch Agent**
- Collects SSH authentication logs from `/var/log/secure`.
- Forwards logs to a dedicated CloudWatch Logs log group.

**4. CloudWatch Logs and Lambda**
- CloudWatch Logs subscription filter forwards matching authentication events to a Lambda function.
- Lambda parses log events and counts failed SSH attempts by source IP.
- A configurable threshold triggers incident creation.

**5. Amazon GuardDuty**
- Provides foundational threat detection using AWS telemetry.
- Monitors CloudTrail management events, DNS logs, and VPC Flow Logs.
- Generates findings for suspicious activity.

**6. Amazon EventBridge**
- Matches GuardDuty findings with severity of 7 or higher that reference EC2 instances.
- Routes matching findings to the GuardDuty response Lambda.

**7. AWS Lambda and Boto3**
- Processes GuardDuty findings.
- Validates resource type, severity, and resource role.
- Identifies the affected EC2 instance.
- Supports incident recording and an EC2 quarantine workflow.

**8. Amazon DynamoDB**
- Stores SSH authentication incidents and GuardDuty security incidents.
- Uses TTL attributes for automatic expiration of eligible records.

**9. Amazon SNS**
- Sends email notifications when security incidents are detected.

**10. Terraform**
- Provisions and manages the AWS infrastructure, IAM permissions, event routing, Lambda functions, databases, and supporting resources.

## Detection Workflows

### Workflow 1: SSH Authentication Failure Detection

1. The test EC2 instance receives SSH authentication attempts.
2. Authentication events are written to `/var/log/secure`.
3. CloudWatch Agent forwards the log file to CloudWatch Logs.
4. A CloudWatch Logs subscription filter forwards matching events to the SSH detection Lambda.
5. Lambda parses failed authentication events and identifies their source IP addresses.
6. Failed attempts are counted within a rolling five-minute window.
7. When the configurable threshold of five failures is reached, an incident is created.
8. The incident is stored in DynamoDB.
9. An SNS notification is published.

**Example detection configuration:**

| Parameter | Value |
|---|---|
| Detection threshold | 5 failures |
| Detection window | 300 seconds |
| Incident type | SSH_AUTHENTICATION_FAILURES |
| Risk level | MEDIUM |
| Response action | ALERT_ONLY |

### Workflow 2: GuardDuty Threat Detection and Response

1. GuardDuty generates a security finding.
2. EventBridge evaluates the finding against the configured event rule.
3. Findings with severity of 7 or higher and EC2 instance resources are routed to Lambda.
4. Lambda validates the finding's resource role.
5. Only findings where `detail.service.resourceRole` is `ACTOR` are eligible for the response workflow.
6. The instance ID and finding details are extracted.
7. The incident is recorded in DynamoDB.
8. SNS sends an email notification.

The resource-role validation helps prevent automatically isolating an EC2 instance that is merely the target of an attack.

### EC2 Network Quarantine Capability

The project also implements a generic EC2 network quarantine workflow.

When configured for quarantine response, the Lambda can:

- Identify the EC2 instance associated with a qualifying finding.
- Discover its network interfaces.
- Identify the security groups currently attached to those interfaces.
- Create or reuse a quarantine security group in the instance's VPC.
- Preserve the original security group configuration in the incident record.
- Replace the security groups on the instance's network interfaces with the quarantine security group.
- Verify the resulting configuration.
- Update the incident's remediation status.
- Attempt rollback if the quarantine operation fails.

The quarantine security group is designed without inbound or outbound rules.

**Testing status:** The GuardDuty finding-to-incident workflow was successfully tested in `ALERT_ONLY` mode. The quarantine implementation is present in the code, but live automatic quarantine was not claimed as an end-to-end verified test.

## Security Controls

- SSH access restricted to the authorized Kali public IP address using a `/32` CIDR.
- IMDSv2 required on the EC2 instance.
- Encrypted EBS root volume.
- Dedicated IAM roles for EC2 and Lambda.
- IAM permissions scoped to project resources where practical.
- CloudWatch log retention configured to seven days.
- DynamoDB incident records configured with TTL.
- GuardDuty optional protection features left disabled for this foundational lab.
- Dedicated quarantine security group for network isolation.

## Technology Stack

| Technology | Purpose |
|---|---|
| AWS EC2 | Test workload |
| Kali Linux | Controlled attack simulation |
| Amazon GuardDuty | Threat detection |
| Amazon EventBridge | Event routing |
| AWS Lambda | Detection and response automation |
| Python 3.12 | Detection and response logic |
| Boto3 | AWS service integration |
| Amazon CloudWatch | Log collection and monitoring |
| Amazon DynamoDB | Incident storage |
| Amazon SNS | Security notifications |
| AWS IAM | Access control |
| Terraform | Infrastructure as Code |
| Amazon VPC | Network isolation |

## Testing and Validation

The following tests were completed successfully.

### Test 1: SSH Authentication Failure Detection

- Generated five manual failed SSH authentication attempts from the controlled Kali environment.
- Verified authentication events in CloudWatch Logs.
- Confirmed Lambda processed the events.
- Confirmed the threshold of five failures was reached within the configured window.
- Verified incident creation in DynamoDB.
- Confirmed receipt of the SNS email notification.

### Test 2: GuardDuty EventBridge Integration

- Enabled the GuardDuty detector.
- Generated a GuardDuty sample finding.
- Verified that EventBridge invoked the GuardDuty response Lambda.
- Confirmed that a finding with resource role `TARGET` was ignored.

### Test 3: GuardDuty ACTOR Finding

- Invoked the GuardDuty response Lambda with a synthetic finding representing an EC2 `ACTOR`.
- Used severity `8.0`.
- Verified that the Lambda processed the finding successfully.
- Confirmed incident creation in DynamoDB.
- Confirmed SNS email delivery.

**Verified incident example:**

```json
{
  "incident_id": "GUARDDUTY#portfolio-test-actor-002",
  "finding_id": "portfolio-test-actor-002",
  "instance_id": "i-0dd9569305658ef77",
  "finding_type": "UnauthorizedAccess:EC2/TorClient",
  "severity": "8.0",
  "resource_role": "ACTOR",
  "status": "OPEN",
  "response_action": "ALERT_ONLY",
  "remediation_status": "NOT_STARTED"
}
```

Note: This was a synthetic Lambda test event, not evidence that GuardDuty independently detected an actual Tor client on the EC2 instance.

## Repository Structure

```text
aws-ec2-incident-response/
│
├── scripts/
│   ├── main.tf
│   ├── variables.tf
│   ├── ssh_detection.tf
│   ├── eventbridge.tf
│   ├── cloudwatch.tf
│   ├── ec2_iam.tf
│   ├── outputs.tf
│   └── providers.tf
│   
│
├── scripts/
│   ├── detection.py
│   └── guardduty_response.py
│
├── .gitignore
└── README.md
```

Additional Terraform files may be present depending on how resources are organized in the repository.

## Deployment

### Prerequisites

- AWS account
- AWS CLI configured with appropriate credentials
- Terraform installed
- Python 3.12
- Kali Linux environment
- SSH key pair for the controlled test environment

### Deployment Steps

1. Clone the repository:

```bash
git clone https://github.com/aaankeet/aws-ec2-incident-response.git
cd aws-ec2-incident-response
```

2. Initialize Terraform:

```bash
terraform init
```

3. Review the required variables and configure the Kali public IP CIDR:

```hcl
attacker_cidr = "YOUR_KALI_PUBLIC_IP/32"
```

4. Review the deployment plan:

```bash
terraform plan
```

5. Deploy the infrastructure:

```bash
terraform apply
```

6. Configure the CloudWatch Agent and rsyslog on the EC2 instance to collect SSH authentication logs.

7. Confirm the CloudWatch Logs subscription filter and Lambda functions are active.

8. Perform only authorized, controlled SSH authentication tests against the lab instance.

## Important Security Considerations and Limitations

- GuardDuty findings are security indicators and require investigation before treating them as confirmed compromise.
- The EventBridge rule forwards qualifying EC2 findings, but Lambda performs the additional `ACTOR` role validation.
- SSH authentication failure detection identifies repeated failures; it does not establish that an account was compromised.
- The SSH detector and GuardDuty detector are separate pipelines with different detection coverage.
- Quarantine replaces security groups on the instance's network interfaces. Existing tracked connections may not be terminated immediately.
- Security group quarantine does not terminate malicious processes or revoke already-issued instance profile credentials.
- Quarantining an instance can interrupt applications and management access.
- The Lambda EC2 permissions use broad resource scope for some discovery and network-interface operations. A production deployment should further restrict permissions where AWS supports resource-level authorization.
- The project uses foundational GuardDuty detection and does not enable optional paid protection plans.
- AWS service charges may apply for EC2 runtime, EBS, public IPv4, CloudWatch Logs, GuardDuty, and other resources.

## Cleanup

To avoid unnecessary AWS charges, destroy the lab infrastructure when testing is complete.

From the Terraform project directory:

```bash
terraform destroy
```

Review the proposed deletions and confirm.

Also verify that the GuardDuty detector has been disabled or deleted if it was created outside Terraform.

Check the AWS Billing console for any remaining billable resources.

## Learning Outcomes

This project demonstrates practical experience with:

- AWS threat detection and incident response.
- SSH authentication monitoring.
- Centralized security logging.
- Event-driven serverless architecture.
- GuardDuty and EventBridge integration.
- Python-based security automation using Boto3.
- DynamoDB incident management.
- SNS security alerting.
- EC2 network isolation concepts.
- IAM permissions and least-privilege considerations.
- Terraform-based infrastructure deployment.

## Disclaimer

This project was developed for educational and portfolio purposes in an AWS environment controlled by the author. Attack simulations were restricted to authorized lab infrastructure. No third-party systems were targeted.

---

**Project:** AWS EC2 Attack Simulation, Threat Detection & Automated Incident Response

**Focus Areas:** AWS Security | Threat Detection | Incident Response | Security Automation | Infrastructure as Code
