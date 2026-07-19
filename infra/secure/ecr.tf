# FIX (CKV_AWS_51 / CKV_AWS_136): scan on push, immutable tags, CMK encryption.
resource "aws_ecr_repository" "app" {
  name                 = "llmseclab"
  image_tag_mutability = "IMMUTABLE"

  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "KMS"
    kms_key         = aws_kms_key.data.arn
  }
}
