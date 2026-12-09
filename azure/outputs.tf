output "linux_public_ip" {
  description = "Public address of the Linux jump host."
  value       = azurerm_public_ip.linux.ip_address
}

output "dc_private_ip" {
  description = "Private address of the domain controller."
  value       = local.dc_ip
}

output "ssh_command" {
  description = "SSH into the Linux VM."
  value       = "ssh -i ~/.ssh/id_ed25519_azurelab labadmin@${azurerm_public_ip.linux.ip_address}"
}

output "rdp_tunnel_command" {
  description = "Forward local port 33389 to the DC's RDP port through the Linux VM."
  value       = "ssh -i ~/.ssh/id_ed25519_azurelab -L 33389:${local.dc_ip}:3389 labadmin@${azurerm_public_ip.linux.ip_address}"
}

output "dc_admin_password" {
  description = "Local admin password of DC01; read with terraform output -raw dc_admin_password."
  value       = random_password.dc_admin.result
  sensitive   = true
}
