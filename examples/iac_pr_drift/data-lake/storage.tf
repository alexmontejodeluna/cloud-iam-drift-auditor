resource "aws_s3_bucket" "datalake_silver" {
  bucket            = "acme-datalake-silver"
  acl               = "public-read"
  block_public_acls = false
}

resource "aws_ebs_volume" "etl_worker" {
  size      = 200
  encrypted = false
}
