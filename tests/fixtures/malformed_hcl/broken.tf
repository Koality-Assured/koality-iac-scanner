# Intentionally malformed HCL fixture for parser error tests.
resource "aws_s3_bucket" "broken" {
  bucket = "missing-closing-brace"
