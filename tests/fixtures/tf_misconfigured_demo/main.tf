# Synthetic Terraform fixture demonstrating all 12 Slice 1 KIAC-AWS-* findings.
# Contains zero real accounts, credentials, ARNs, or PII.

resource "aws_s3_bucket" "public_data" {
  bucket = "synthetic-public-data"
  acl    = "public-read"
}

resource "aws_s3_bucket_versioning" "public_data_versioning" {
  bucket = aws_s3_bucket.public_data.id

  versioning_configuration {
    status = "Suspended"
  }
}

resource "aws_s3_bucket_public_access_block" "public_data_pab" {
  bucket = aws_s3_bucket.public_data.id

  block_public_acls       = true
  block_public_policy     = false
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "public_data_sse" {
  bucket = aws_s3_bucket.public_data.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "none"
    }
  }
}

resource "aws_ebs_volume" "unencrypted_data" {
  availability_zone = "us-east-1a"
  size              = 20
  encrypted         = false
}

resource "aws_security_group" "open_admin" {
  name        = "synthetic-open-admin"
  description = "Synthetic deliberately misconfigured security group"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port        = 3389
    to_port          = 3389
    protocol         = "tcp"
    ipv6_cidr_blocks = ["::/0"]
  }
}

resource "aws_instance" "legacy_imds" {
  ami           = "ami-00000000000000000"
  instance_type = "t3.micro"

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }
}

resource "aws_cloudtrail" "weak_trail" {
  name                       = "synthetic-weak-trail"
  s3_bucket_name             = aws_s3_bucket.public_data.id
  enable_log_file_validation = false
  is_multi_region_trail      = false
}

resource "aws_iam_policy" "wildcard_admin" {
  name   = "synthetic-wildcard-admin"
  policy = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}"
}

resource "aws_db_instance" "unencrypted_db" {
  identifier        = "synthetic-unencrypted-db"
  engine            = "postgres"
  instance_class    = "db.t3.micro"
  allocated_storage = 20
  storage_encrypted = false
}
