resource "aws_s3_bucket" "datalake_silver" {
  bucket            = "acme-datalake-silver"
  acl               = "private"
  block_public_acls = true
}

resource "aws_ebs_volume" "etl_worker" {
  size      = 200
  encrypted = true
}
