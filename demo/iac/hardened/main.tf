# Hardened public access configuration for comparison.
# Static security demonstration only.

resource "aws_s3_bucket_public_access_block" "demo" {
  bucket = "trustgate-demo-not-deployed"

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
