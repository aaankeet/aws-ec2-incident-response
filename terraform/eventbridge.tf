# Create EventBridge Rule to trigger Lambda function when GuardDuty Generates Findings
resource "aws_cloudwatch_event_rule" "guardduty_ec2_findings" {
  name        = "${var.project_name}-guardduty-ec2-findings"
  description = "Detect high and critical GuardDuty EC2 findings"

  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]

    detail = {
      severity = [
        {
          numeric = [">=", 7]
        }
      ]

      resource = {
        resourceType = ["Instance"]
      }
    }
  })
}

# Set GuardDuty Response Lambda function as target
resource "aws_cloudwatch_event_target" "guardduty_ec2_lambda_target" {
  rule      = aws_cloudwatch_event_rule.guardduty_ec2_findings.name
  target_id = "GuardDutyResponseLambda"
  arn       = aws_lambda_function.guardduty_response_lambda.arn
}
