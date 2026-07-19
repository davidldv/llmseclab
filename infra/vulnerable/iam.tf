resource "aws_iam_role" "instance" {
  name = "llmseclab-instance"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

# VULN (CKV_AWS_63 / CKV_AWS_355): wildcard action + resource. This is the role
# IMDS serves — SSRF->IMDS steals exactly these credentials.
resource "aws_iam_role_policy" "instance" {
  name = "llmseclab-instance"
  role = aws_iam_role.instance.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

resource "aws_iam_instance_profile" "instance" {
  name = "llmseclab-instance"
  role = aws_iam_role.instance.name
}
