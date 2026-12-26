variable "region" {
  description = "AWS region to create the host in."
  type        = string
  default     = "eu-north-1"
}

variable "name" {
  description = "Name tag of the host. Its security group is called ssh-<name>."
  type        = string
  default     = "sg-runner-e2e"
}

variable "instance_type" {
  description = "EC2 instance type (x86_64)."
  type        = string
  default     = "t3.medium"
}

variable "root_volume_gb" {
  description = "Size of the root volume in GiB."
  type        = number
  default     = 30
}

variable "subnet_id" {
  description = "Public subnet for the host. Default: a subnet of the region's default VPC."
  type        = string
  default     = null
}

variable "allowed_ssh_cidr" {
  description = "CIDR that may reach SSH. Default: the current public IP of the caller, as /32."
  type        = string
  default     = null
}

variable "repo_url" {
  description = "Repository to clone on the host, over HTTPS and without credentials."
  type        = string
  default     = "https://github.com/StackGuardian/sg-runner.git"

  # The value ends up in a shell script.
  validation {
    condition     = can(regex("^https://[A-Za-z0-9._~/:-]+$", var.repo_url))
    error_message = "repo_url must be a plain https:// URL without credentials."
  }
}

variable "git_ref" {
  description = "Branch or tag to clone on the host. It must be pushed."
  type        = string
  default     = "main"

  # The value ends up in a shell script.
  validation {
    condition     = can(regex("^[A-Za-z0-9_][A-Za-z0-9._/+#@-]*$", var.git_ref))
    error_message = "git_ref must be a branch or tag name (is this a detached HEAD?)."
  }
}

variable "ttl_hours" {
  description = "Hours after boot at which the host terminates itself."
  type        = number
  default     = 4

  validation {
    condition     = var.ttl_hours >= 1 && var.ttl_hours <= 24 && floor(var.ttl_hours) == var.ttl_hours
    error_message = "ttl_hours must be a whole number from 1 to 24."
  }
}
