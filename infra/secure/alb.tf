# FIX (CKV_AWS_150): deletion protection on.
resource "aws_lb" "app" {
  #checkov:skip=CKV_AWS_91:out of scope for this teaching lab — the tracked security deltas are the seven in infra/README.md (access logging needs a dedicated, bucket-policy-hardened S3 bucket)
  #checkov:skip=CKV2_AWS_28:out of scope for this teaching lab — the tracked security deltas are the seven in infra/README.md (WAF is separate infra, not one of the seven deltas)
  name                       = "llmseclab"
  load_balancer_type         = "application"
  subnets                    = [aws_subnet.main.id]
  security_groups            = [aws_security_group.alb.id]
  drop_invalid_header_fields = true
  enable_deletion_protection = true
}

# FIX (CKV_AWS_261): health check defined.
resource "aws_lb_target_group" "app" {
  name     = "llmseclab"
  port     = 8000
  protocol = "HTTPS"
  vpc_id   = aws_vpc.main.id

  health_check {
    enabled             = true
    path                = "/"
    protocol            = "HTTPS"
    healthy_threshold   = 3
    unhealthy_threshold = 3
    timeout             = 5
    interval            = 30
    matcher             = "200"
  }
}

# FIX (CKV_AWS_2 / CKV_AWS_103): HTTPS listener with TLS policy; no plain HTTP.
resource "aws_lb_listener" "app" {
  load_balancer_arn = aws_lb.app.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = "arn:aws:acm:us-east-1:000000000000:certificate/mock"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}
