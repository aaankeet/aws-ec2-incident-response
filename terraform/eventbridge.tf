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
