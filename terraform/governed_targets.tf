# Isolated Lab VPC ($0 cost — no NAT Gateway, no EC2 instances)
resource "aws_vpc" "governed_vpc" {
  cidr_block           = "10.50.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name = "${local.name_prefix}-vpc"
  }
}

# Governed Target 1: Zero Trust Baseline Security Group (zero public ingress, zero wide egress)
resource "aws_security_group" "governed_sg" {
  name        = "${local.name_prefix}-governed-sg"
  description = "Governed application security group protected by automated SOAR remediation"
  vpc_id      = aws_vpc.governed_vpc.id

  tags = {
    Name = "${local.name_prefix}-governed-sg"
  }
}

# Governed Target 2: Hardened Application S3 Bucket (protected against public exposure drift)
resource "aws_s3_bucket" "governed_app_bucket" {
  bucket        = "${local.name_prefix}-governed-app"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "governed_app_bucket" {
  bucket                  = aws_s3_bucket.governed_app_bucket.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "governed_app_bucket" {
  bucket = aws_s3_bucket.governed_app_bucket.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "governed_app_bucket" {
  bucket = aws_s3_bucket.governed_app_bucket.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.compliance_key.arn
    }
    bucket_key_enabled = true
  }
}

data "aws_iam_policy_document" "governed_app_bucket_policy" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.governed_app_bucket.arn, "${aws_s3_bucket.governed_app_bucket.arn}/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "governed_app_bucket" {
  bucket = aws_s3_bucket.governed_app_bucket.id
  policy = data.aws_iam_policy_document.governed_app_bucket_policy.json

  depends_on = [aws_s3_bucket_public_access_block.governed_app_bucket]
}
