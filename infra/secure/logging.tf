# FIX (CKV2_AWS_64): explicit key policy (root-account admin) on every CMK below.
locals {
  kms_root_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "EnableIAMUserPermissions"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::000000000000:root" }
      Action    = "kms:*"
      Resource  = "*"
    }]
  })
}

resource "aws_kms_key" "logs" {
  description             = "llmseclab log encryption"
  enable_key_rotation     = true
  deletion_window_in_days = 7
  policy                  = local.kms_root_policy
}

# FIX (CKV_AWS_149 / CKV_AWS_136): CMK for Secrets Manager + ECR image encryption.
resource "aws_kms_key" "data" {
  description             = "llmseclab secrets + ECR encryption"
  enable_key_rotation     = true
  deletion_window_in_days = 7
  policy                  = local.kms_root_policy
}

# FIX (CKV_AWS_158 / CKV_AWS_338): KMS-encrypted, retention set.
resource "aws_cloudwatch_log_group" "app" {
  name              = "/llmseclab/app"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.logs.arn
}
