# VULN (CKV_AWS_79): IMDSv1 allowed — http_tokens "optional" lets a naive
# SSRF GET to 169.254.169.254 read the instance role credentials.
resource "aws_launch_template" "app" {
  name_prefix   = "llmseclab-"
  image_id      = "ami-0abcdef1234567890"
  instance_type = "t3.micro"

  iam_instance_profile {
    arn = aws_iam_instance_profile.instance.arn
  }

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }
}

resource "aws_ecs_cluster" "main" {
  name = "llmseclab"
}

# VULN (no dedicated Checkov policy fires for this in this version — see
# infra/README.md): secrets passed as plaintext environment variables in the
# task definition. Reviewer-visible in the `environment` block below.
resource "aws_ecs_task_definition" "app" {
  family                = "llmseclab"
  container_definitions = jsonencode([
    {
      name      = "app"
      image     = "llmseclab:latest"
      essential = true
      environment = [
        { name = "OPENROUTER_API_KEY", value = "sk-or-PLAINTEXT-SECRET" },
        { name = "APP_SECRET", value = "PLAINTEXT-SESSION-SECRET" }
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
