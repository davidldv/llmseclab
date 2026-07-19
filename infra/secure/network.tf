resource "aws_vpc" "main" {
  #checkov:skip=CKV2_AWS_11:out of scope for this teaching lab — the tracked security deltas are the seven in infra/README.md (flow-log delivery needs a destination log group/bucket + IAM role)
  cidr_block = "10.0.0.0/16"
}

resource "aws_subnet" "main" {
  vpc_id     = aws_vpc.main.id
  cidr_block = "10.0.1.0/24"
}

# ALB security group: HTTPS from the internet to the ALB only.
resource "aws_security_group" "alb" {
  name        = "llmseclab-alb"
  description = "ALB ingress: HTTPS from internet, egress to app instances"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "HTTPS from internet to ALB"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "to app instances"
    from_port   = 8000
    to_port     = 8000
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
}

# FIX (CKV_AWS_260 / CKV_AWS_24): app instances accept traffic only from the ALB SG.
resource "aws_security_group" "app" {
  name        = "llmseclab-app"
  description = "App instances: ingress from ALB SG only, HTTPS egress only"
  vpc_id      = aws_vpc.main.id

  ingress {
    description     = "from ALB only"
    from_port       = 8000
    to_port         = 8000
    protocol        = "tcp"
    security_groups = [aws_security_group.alb.id]
  }

  egress {
    description = "https egress only"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# FIX (CKV2_AWS_12): lock down the VPC's auto-created default SG — deny all.
resource "aws_default_security_group" "main" {
  vpc_id = aws_vpc.main.id
  # Intentionally no ingress/egress blocks: default-deny.
}
