output "instance_id" {
  description = "ID of the host."
  value       = aws_instance.host.id
}

output "public_ip" {
  description = "Public IP address of the host."
  value       = aws_instance.host.public_ip
}

output "region" {
  description = "Region the host runs in."
  value       = var.region
}

output "availability_zone" {
  description = "Availability zone the host runs in."
  value       = data.aws_subnet.host.availability_zone
}

output "ami_id" {
  description = "Image the host was created from."
  value       = aws_instance.host.ami
}

output "ssh_allowed_from" {
  description = "CIDR that may reach SSH."
  value       = local.ssh_cidr
}

output "self_destruct" {
  description = "When the host deletes itself."
  value       = "The host terminates itself ${var.ttl_hours} hour(s) after boot."
}
