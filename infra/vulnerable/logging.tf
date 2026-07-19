# VULN (CKV_AWS_158 / CKV_AWS_338): no KMS encryption, no retention.
resource "aws_cloudwatch_log_group" "app" {
  name = "/llmseclab/app"
}
