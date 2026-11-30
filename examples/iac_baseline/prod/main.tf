resource "aws_s3_bucket" "prod_analytics" {
  bucket = "acme-prod-analytics"
  acl    = "private"
}

resource "aws_s3_bucket_public_access_block" "prod_analytics" {
  bucket            = aws_s3_bucket.prod_analytics.id
  block_public_acls = true
}

resource "aws_db_instance" "erp_core" {
  identifier              = "erp-core-prod"
  storage_encrypted       = true
  backup_retention_period = 30
  db_password             = var.erp_db_password
}

resource "aws_lb_listener" "api_https" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"
}

resource "aws_security_group" "bastion" {
  name = "prod-bastion-sg"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.20.0.0/16"]
  }
}
