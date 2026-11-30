resource "aws_s3_bucket" "prod_analytics" {
  bucket = "acme-prod-analytics"
  acl    = "private"
}

resource "aws_db_instance" "erp_core" {
  identifier              = "erp-core-prod"
  storage_encrypted       = false
  backup_retention_period = 30
  db_password             = "DEMO_PLACEHOLDER_VALUE_NOT_REAL"
}

resource "aws_lb_listener" "api_https" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS-1-0-2015-04"
}

resource "aws_security_group" "bastion" {
  name = "prod-bastion-sg"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
