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

# FIX (CKV_AWS_63 / CKV_AWS_355): least privilege — only the two secrets and the
# app log stream, no wildcards.
resource "aws_iam_role_policy" "instance" {
  name = "llmseclab-instance"
  role = aws_iam_role.instance.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue"]
        Resource = [
          aws_secretsmanager_secret.openrouter.arn,
          aws_secretsmanager_secret.app.arn,
        ]
      },
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.app.arn}:*"
      },
    ]
  })
}

resource "aws_iam_instance_profile" "instance" {
  name = "llmseclab-instance"
  role = aws_iam_role.instance.name
}
