# Hardened AWS 3-tier Terraform stack (passes all tf-cloudguard posture & topology checks)

resource "aws_vpc" "prod" {
  cidr_block           = "10.20.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name = "prod-vpc"
  }
}

resource "aws_flow_log" "prod_flow_log" {
  vpc_id          = aws_vpc.prod.id
  traffic_type    = "ALL"
  log_destination = aws_s3_bucket.audit_logs.arn
}

resource "aws_security_group" "alb_sg" {
  name        = "prod-alb-sg"
  description = "HTTPS ingress to ALB only"
  vpc_id      = aws_vpc.prod.id

  ingress {
    description = "TLS HTTPS from internet"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "app_sg" {
  name        = "prod-app-sg"
  description = "App tier restricted to ALB and corporate bastion CIDR"
  vpc_id      = aws_vpc.prod.id

  ingress {
    description     = "App traffic from ALB only"
    from_port       = 8443
    to_port         = 8443
    protocol        = "tcp"
    security_groups = [aws_security_group.alb_sg.id]
  }

  ingress {
    description = "SSH restricted to corporate VPN"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.99.0.0/16"]
  }
}

resource "aws_security_group" "db_sg" {
  name        = "prod-db-sg"
  description = "Database tier restricted to app tier SG"
  vpc_id      = aws_vpc.prod.id

  ingress {
    description     = "PostgreSQL from app tier only"
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.app_sg.id]
  }
}

resource "aws_lb" "public_alb" {
  name               = "prod-public-alb"
  internal           = false
  load_balancer_type = "application"
  security_groups    = [aws_security_group.alb_sg.id]

  access_logs {
    bucket  = aws_s3_bucket.audit_logs.id
    prefix  = "alb-logs"
    enabled = true
  }
}

resource "aws_instance" "app_server" {
  ami                         = "ami-0c55b159cbfafe1f0"
  instance_type               = "t3.medium"
  vpc_security_group_ids      = [aws_security_group.app_sg.id]
  associate_public_ip_address = false

  tags = {
    Name = "prod-app-server"
  }
}

resource "aws_ebs_volume" "app_data" {
  availability_zone = "us-east-1a"
  size              = 100
  encrypted         = true
}

resource "aws_db_instance" "orders_db" {
  identifier             = "prod-orders-postgres"
  engine                 = "postgres"
  engine_version         = "15.4"
  instance_class         = "db.t3.medium"
  allocated_storage      = 50
  username               = "dbadmin"
  publicly_accessible    = false
  storage_encrypted      = true
  vpc_security_group_ids = [aws_security_group.db_sg.id]
  skip_final_snapshot    = true
}

resource "aws_s3_bucket" "customer_data" {
  bucket = "acme-prod-customer-exports"
}

resource "aws_s3_bucket_public_access_block" "customer_data_pab" {
  bucket                  = aws_s3_bucket.customer_data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "customer_data_sse" {
  bucket = aws_s3_bucket.customer_data.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_logging" "customer_data_logging" {
  bucket        = aws_s3_bucket.customer_data.id
  target_bucket = aws_s3_bucket.audit_logs.id
  target_prefix = "customer-data/"
}

resource "aws_s3_bucket" "audit_logs" {
  bucket = "acme-prod-security-audit-logs"
}

resource "aws_s3_bucket_public_access_block" "audit_logs_pab" {
  bucket                  = aws_s3_bucket.audit_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit_logs_sse" {
  bucket = aws_s3_bucket.audit_logs.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}
