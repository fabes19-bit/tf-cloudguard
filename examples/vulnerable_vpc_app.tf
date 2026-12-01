# Realistic vulnerable AWS 3-tier Terraform stack for tf-cloudguard demonstrations

resource "aws_vpc" "prod" {
  cidr_block           = "10.20.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name        = "prod-vpc"
    Environment = "production"
  }
}

resource "aws_security_group" "web_sg" {
  name        = "prod-web-sg"
  description = "Overly permissive ingress for public web/LB tier"
  vpc_id      = aws_vpc.prod.id

  ingress {
    description = "Public HTTP"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "CRITICAL: Unrestricted SSH from internet"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "CRITICAL: Unrestricted RDP from internet"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "db_sg" {
  name        = "prod-db-sg"
  description = "Insecure database security group"
  vpc_id      = aws_vpc.prod.id

  ingress {
    description = "CRITICAL: PostgreSQL exposed to 0.0.0.0/0"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_lb" "public_alb" {
  name               = "prod-public-alb"
  internal           = false
  load_balancer_type = "application"
  security_groups    = [aws_security_group.web_sg.id]

  tags = {
    Name = "prod-public-alb"
  }
}

resource "aws_instance" "app_server" {
  ami                         = "ami-0c55b159cbfafe1f0"
  instance_type               = "t3.medium"
  vpc_security_group_ids      = [aws_security_group.web_sg.id]
  associate_public_ip_address = true

  tags = {
    Name      = "prod-app-server"
    Database  = aws_db_instance.orders_db.address
    DataStore = aws_s3_bucket.customer_data.id
  }
}

resource "aws_ebs_volume" "app_data" {
  availability_zone = "us-east-1a"
  size              = 100
  encrypted         = false

  tags = {
    Name = "prod-app-data-ebs"
  }
}

resource "aws_db_instance" "orders_db" {
  identifier             = "prod-orders-postgres"
  engine                 = "postgres"
  engine_version         = "15.4"
  instance_class         = "db.t3.medium"
  allocated_storage      = 50
  username               = "dbadmin"
  publicly_accessible    = true
  storage_encrypted      = false
  vpc_security_group_ids = [aws_security_group.db_sg.id]
  skip_final_snapshot    = true
}

resource "aws_s3_bucket" "customer_data" {
  bucket = "acme-prod-customer-exports"
  acl    = "public-read"

  tags = {
    Name = "acme-prod-customer-exports"
  }
}
