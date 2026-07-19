# VULN (CKV_AWS_51 / CKV_AWS_136): image scanning off, mutable tags.
resource "aws_ecr_repository" "app" {
  name                 = "llmseclab"
  image_tag_mutability = "MUTABLE"

  image_scanning_configuration {
    scan_on_push = false
  }
}
