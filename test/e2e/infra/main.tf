provider "aws" {
  region = var.region

  default_tags {
    tags = {
      Project   = var.name
      ManagedBy = "opentofu"
    }
  }
}

# Latest Ubuntu 24.04 image, published by Canonical.
data "aws_ssm_parameter" "ubuntu" {
  name = "/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id"
}

data "aws_vpc" "default" {
  count   = var.subnet_id == null ? 1 : 0
  default = true
}

data "aws_subnets" "default" {
  count = var.subnet_id == null ? 1 : 0

  filter {
    name   = "vpc-id"
    values = [data.aws_vpc.default[0].id]
  }

  filter {
    name   = "default-for-az"
    values = ["true"]
  }

  lifecycle {
    postcondition {
      condition     = length(self.ids) > 0
      error_message = "The default VPC has no default subnet. Set subnet_id."
    }
  }
}

data "aws_subnet" "host" {
  id = var.subnet_id != null ? var.subnet_id : sort(data.aws_subnets.default[0].ids)[0]
}

data "http" "caller_ip" {
  count = var.allowed_ssh_cidr == null ? 1 : 0
  url   = "https://checkip.amazonaws.com"

  lifecycle {
    postcondition {
      condition     = self.status_code == 200 && can(cidrnetmask("${chomp(self.response_body)}/32"))
      error_message = "Could not look up the public IPv4 address of the caller. Set allowed_ssh_cidr."
    }
  }
}

locals {
  ssh_cidr = var.allowed_ssh_cidr != null ? var.allowed_ssh_cidr : "${chomp(data.http.caller_ip[0].response_body)}/32"
}

resource "aws_security_group" "host" {
  name        = "ssh-${var.name}" # AWS rejects names that begin with "sg-"
  description = "Throwaway sg-runner end-to-end host: SSH from one address"
  vpc_id      = data.aws_subnet.host.vpc_id

  ingress {
    description = "SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [local.ssh_cidr]
  }

  egress {
    description = "All outbound"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = var.name
  }
}

# No key pair: connect.sh pushes a short-lived key with EC2 Instance Connect.
# No instance profile: a runner should not have an IAM role (see README.md), and
# registration re-points the SSM agent, which would cut a Session Manager
# session.
resource "aws_instance" "host" {
  # insecure_value: the image ID is public, no need to hide it in the plan.
  ami                    = data.aws_ssm_parameter.ubuntu.insecure_value
  instance_type          = var.instance_type
  subnet_id              = data.aws_subnet.host.id
  vpc_security_group_ids = [aws_security_group.host.id]
  # Public on purpose: the host needs outbound internet to register, and SSH
  # from the one address the security group allows. NOSONAR marks this as
  # reviewed for SonarCloud (terraform:S6329).
  associate_public_ip_address = true # NOSONAR

  # The host shuts itself down after ttl_hours, which deletes it.
  instance_initiated_shutdown_behavior = "terminate"

  user_data = templatefile("${path.module}/user-data.sh.tftpl", {
    git_ref     = var.git_ref
    repo_url    = var.repo_url
    ttl_minutes = var.ttl_hours * 60
  })
  user_data_replace_on_change = true

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = var.root_volume_gb
    encrypted             = true
    delete_on_termination = true
  }

  tags = {
    Name = var.name
  }

  lifecycle {
    # A new image release must not replace a host that is in use.
    ignore_changes = [ami]
  }
}
