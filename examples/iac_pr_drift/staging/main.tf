resource "aws_cloudtrail" "staging_trail" {
  name           = "staging-audit-trail"
  enable_logging = false
}

resource "aws_db_instance" "staging_db" {
  identifier              = "staging-app-db"
  storage_encrypted       = true
  backup_retention_period = 0
}
