# FIX (CKV_AWS_79): IMDSv2 required — a tokenless SSRF GET to 169.254.169.254
# is denied, so the instance role credentials cannot be read.
resource "aws_launch_template" "app" {
  name_prefix   = "llmseclab-"
  image_id      = "ami-0abcdef1234567890"
  instance_type = "t3.micro"

  iam_instance_profile {
    arn = aws_iam_instance_profile.instance.arn
  }

  # FIX (CKV2_AWS_5): attach the app SG so it's provably in use, not orphaned.
  vpc_security_group_ids = [aws_security_group.app.id]

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }
}

# FIX (CKV_AWS_65): container insights enabled for cluster-level observability.
resource "aws_ecs_cluster" "main" {
  name = "llmseclab"

  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

# FIX: secrets pulled from Secrets Manager, never inlined as plaintext env.
# FIX (CKV_AWS_336): container root filesystem is read-only.
resource "aws_ecs_task_definition" "app" {
  family                = "llmseclab"
  container_definitions = jsonencode([
    {
      name                   = "app"
      image                  = "llmseclab:latest"
      essential              = true
      readonlyRootFilesystem = true
      secrets = [
        { name = "OPENROUTER_API_KEY", valueFrom = aws_secretsmanager_secret.openrouter.arn },
        { name = "APP_SECRET", valueFrom = aws_secretsmanager_secret.app.arn }
      ]
    }
  ])
}

resource "aws_ecs_service" "app" {
  name            = "llmseclab"
  cluster         = aws_ecs_cluster.main.id
  task_definition = aws_ecs_task_definition.app.arn
  desired_count   = 1
}

# FIX (CKV_AWS_149): secrets encrypted at rest with our own CMK, not the AWS-managed default key.
resource "aws_secretsmanager_secret" "openrouter" {
  #checkov:skip=CKV2_AWS_57:out of scope for this teaching lab — the tracked security deltas are the seven in infra/README.md (rotation needs a Lambda rotation function)
  name       = "llmseclab/openrouter-api-key"
  kms_key_id = aws_kms_key.data.arn
}

resource "aws_secretsmanager_secret" "app" {
  #checkov:skip=CKV2_AWS_57:out of scope for this teaching lab — the tracked security deltas are the seven in infra/README.md (rotation needs a Lambda rotation function)
  name       = "llmseclab/app-secret"
  kms_key_id = aws_kms_key.data.arn
}
