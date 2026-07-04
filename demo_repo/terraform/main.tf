provider "aws" {
  region     = "us-east-1"
  access_key = var.aws_access_key
  secret_key = "fake_secret_key_value_not_real"
}

# 1. Public, unencrypted S3 bucket
resource "aws_s3_bucket" "public_unencrypted_bucket" {
  bucket = "vulnerable-public-unencrypted-s3-bucket-demo"
}

resource "aws_s3_bucket_public_access_block" "public_unencrypted_bucket_access" {
  bucket = aws_s3_bucket.public_unencrypted_bucket.id

  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

# 2. Security group with inbound rule allowing TCP port 22 from 0.0.0.0/0
resource "aws_security_group" "vulnerable_ssh_sg" {
  name        = "vulnerable-ssh-sg"
  description = "Security group with port 22 open to the world"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# 3. Database instance with encryption switched off
resource "aws_db_instance" "unencrypted_db" {
  allocated_storage    = 10
  db_name              = "vulnerable_db"
  engine               = "mysql"
  engine_version       = "8.0"
  instance_class       = "db.t3.micro"
  username             = "admin"
  password             = var.db_password
  parameter_group_name = "default.mysql8.0"
  skip_final_snapshot  = true
  storage_encrypted    = false
}

# 4. Clean second S3 bucket: private and encrypted
resource "aws_s3_bucket" "clean_private_encrypted_bucket" {
  bucket = "secure-private-encrypted-s3-bucket-demo"
}

resource "aws_s3_bucket_public_access_block" "clean_private_encrypted_bucket_access" {
  bucket = aws_s3_bucket.clean_private_encrypted_bucket.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "clean_bucket_encryption" {
  bucket = aws_s3_bucket.clean_private_encrypted_bucket.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
    }
  }
}
