resource "aws_lb" "app" {
  name               = "llmseclab"
  load_balancer_type = "application"
  subnets            = [aws_subnet.main.id]
  security_groups    = [aws_security_group.app.id]
}

# VULN (CKV_AWS_2 / CKV_AWS_103): plain HTTP listener, no TLS.
resource "aws_lb_target_group" "app" {
  name     = "llmseclab"
  port     = 8000
  protocol = "HTTP"
  vpc_id   = aws_vpc.main.id
}

resource "aws_lb_listener" "app" {
  load_balancer_arn = aws_lb.app.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}
