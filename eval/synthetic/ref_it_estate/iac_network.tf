terraform {
  required_version = ">= 1.5.0"
}

resource "aws_vpc" "prod_core" {
  cidr_block = "10.20.0.0/16"
}

resource "aws_security_group" "db_tier" {
  name   = "core-ledger-sg"
  vpc_id = aws_vpc.prod_core.id
}
