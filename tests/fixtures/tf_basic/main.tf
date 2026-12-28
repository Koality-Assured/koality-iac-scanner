# Synthetic Terraform HCL fixture — no real accounts, credentials, or PII.
resource "aws_s3_bucket" "example_logs" {
  bucket        = "synthetic-example-logs"
  force_destroy = false

  tags = {
    environment = "synthetic"
    managed_by  = "terraform"
  }
}

resource "aws_security_group" "example_app" {
  name        = "synthetic-app-sg"
  description = "Synthetic security group fixture"

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
}
