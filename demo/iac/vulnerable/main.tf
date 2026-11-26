# Intentionally insecure Terraform test fixture.
# Do not deploy this infrastructure.

resource "aws_s3_bucket_public_access_block" "demo" {
  bucket = "trustgate-demo-not-deployed"

  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}
