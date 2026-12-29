# Synthetic Terraform fixture demonstrating all 50 Slice 1 KIAC-AWS-* findings.
# Contains zero real accounts, credentials, ARNs, or PII.

resource "aws_s3_bucket" "public_data" {
  bucket = "synthetic-public-data"
  acl    = "public-read"
}

resource "aws_s3_bucket_versioning" "public_data_versioning" {
  bucket = aws_s3_bucket.public_data.id

  versioning_configuration {
    status     = "Suspended"
    mfa_delete = "Disabled"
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

resource "aws_s3_bucket_policy" "allow_http" {
  bucket = aws_s3_bucket.public_data.id
  policy = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::synthetic-public-data/*\"}]}"
}

resource "aws_s3_bucket_ownership_controls" "legacy_ownership" {
  bucket = aws_s3_bucket.public_data.id

  rule {
    object_ownership = "BucketOwnerPreferred"
  }
}

resource "aws_s3_account_public_access_block" "weak_account_pab" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = false
}

resource "aws_s3_bucket_logging" "blank_logging" {
  bucket        = aws_s3_bucket.public_data.id
  target_bucket = ""
  target_prefix = "logs/"
}

resource "aws_ebs_encryption_by_default" "disabled" {
  enabled = false
}

resource "aws_ebs_volume" "unencrypted_data" {
  availability_zone = "us-east-1a"
  size              = 20
  encrypted         = false
  kms_key_id        = ""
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

  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_default_security_group" "permissive_default" {
  vpc_id = "vpc-00000000"

  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["10.0.0.0/8"]
  }
}

resource "aws_network_acl" "open_nacl" {
  vpc_id = "vpc-00000000"

  ingress {
    protocol   = "tcp"
    rule_no    = 100
    action     = "allow"
    cidr_block = "0.0.0.0/0"
    from_port  = 22
    to_port    = 22
  }

  ingress {
    protocol        = "tcp"
    rule_no         = 110
    action          = "allow"
    ipv6_cidr_block = "::/0"
    from_port       = 3389
    to_port         = 3389
  }
}

resource "aws_flow_log" "accept_only" {
  vpc_id       = "vpc-00000000"
  traffic_type = "ACCEPT"
}

resource "aws_instance" "legacy_imds" {
  ami                         = "ami-00000000000000000"
  instance_type               = "t3.micro"
  associate_public_ip_address = true

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "optional"
    http_put_response_hop_limit = 2
  }
}

resource "aws_launch_template" "legacy_lt" {
  name_prefix = "synthetic-lt-"

  metadata_options {
    http_tokens = "optional"
  }
}

resource "aws_cloudtrail" "weak_trail" {
  name                          = "synthetic-weak-trail"
  s3_bucket_name                = aws_s3_bucket.public_data.id
  enable_log_file_validation    = false
  is_multi_region_trail         = false
  kms_key_id                    = ""
  cloud_watch_logs_group_arn    = ""
  include_global_service_events = false
}

resource "aws_kms_key" "no_rotation" {
  description         = "Synthetic key without rotation"
  enable_key_rotation = false
}

resource "aws_iam_policy" "wildcard_admin" {
  name   = "synthetic-wildcard-admin"
  policy = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}"
}

resource "aws_iam_role" "wildcard_trust" {
  name               = "synthetic-wildcard-trust"
  assume_role_policy = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"sts:AssumeRole\"}]}"
}

resource "aws_iam_account_password_policy" "weak_passwords" {
  minimum_password_length      = 8
  password_reuse_prevention    = 5
  require_uppercase_characters = true
  require_lowercase_characters = true
  require_numbers              = true
  require_symbols              = false
  max_password_age             = 180
}

resource "aws_iam_access_key" "no_pgp" {
  user    = "synthetic-user"
  pgp_key = ""
}

resource "aws_iam_user_login_profile" "no_reset" {
  user                    = "synthetic-user"
  password_reset_required = false
}

resource "aws_db_instance" "unencrypted_db" {
  identifier              = "synthetic-unencrypted-db"
  engine                  = "postgres"
  instance_class          = "db.t3.micro"
  allocated_storage       = 20
  storage_encrypted       = false
  publicly_accessible     = true
  backup_retention_period = 1
  deletion_protection     = false
}

resource "aws_cloudwatch_log_group" "weak_logs" {
  name              = "/synthetic/app"
  kms_key_id        = ""
  retention_in_days = 30
}

resource "aws_sns_topic" "unencrypted_topic" {
  name              = "synthetic-topic"
  kms_master_key_id = ""
}

resource "aws_sqs_queue" "unencrypted_queue" {
  name              = "synthetic-queue"
  kms_master_key_id = ""
}

resource "aws_lambda_function" "unencrypted_env" {
  function_name = "synthetic-fn"
  kms_key_arn   = ""
}

resource "aws_ecr_repository" "no_scan" {
  name = "synthetic-repo"

  image_scanning_configuration {
    scan_on_push = false
  }
}

resource "aws_eks_cluster" "public_api" {
  name = "synthetic-eks"

  vpc_config {
    endpoint_public_access = true
  }
}
