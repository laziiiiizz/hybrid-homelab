# Fake IDs; the provider checks the format even with mocks
mock_provider "azurerm" {
  mock_resource "azurerm_resource_group" {
    defaults = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg" }
  }
  mock_resource "azurerm_virtual_network" {
    defaults = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet" }
  }
  mock_resource "azurerm_subnet" {
    defaults = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet/subnets/servers" }
  }
  mock_resource "azurerm_network_security_group" {
    defaults = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Network/networkSecurityGroups/nsg" }
  }
  mock_resource "azurerm_public_ip" {
    defaults = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Network/publicIPAddresses/pip" }
  }
  mock_resource "azurerm_network_interface" {
    defaults = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/nic" }
  }
  mock_resource "azurerm_windows_virtual_machine" {
    defaults = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/dc01" }
  }
  mock_resource "azurerm_linux_virtual_machine" {
    defaults = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/lnx01" }
  }
}
mock_provider "random" {
  mock_resource "random_password" {
    defaults = { result = "Plan-test-only-1" }
  }
}
mock_provider "time" {}

variables {
  subscription_id = "00000000-0000-0000-0000-000000000000"
  admin_cidr      = "203.0.113.7/32"
  # Throwaway key; the private half was deleted
  ssh_public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINY/ctTgrX0dLJzwabPrRK1sATHDzbBEbUGpTsCBncPH plan-test-only"
}

run "lab_is_up" {
  command = apply
}

# Same options as the drill script; a replaced server has no known ID yet
run "rebuilding_the_dc_keeps_the_linux_server" {
  command = plan

  plan_options {
    replace = [
      azurerm_windows_virtual_machine.dc,
      azurerm_virtual_machine_run_command.promote_dc,
      time_sleep.dc_reboot,
      azurerm_virtual_machine_run_command.dc_dns,
      azurerm_virtual_network_dns_servers.lab,
      azurerm_virtual_machine_run_command.account_policy,
      azurerm_virtual_machine_run_command.audit_policy,
      azurerm_virtual_machine_run_command.windows_exporter,
      azurerm_virtual_machine_run_command.recycle_bin,
      azurerm_virtual_machine_run_command.alloy,
      azurerm_dev_test_global_vm_shutdown_schedule.dc,
    ]
  }

  assert {
    condition     = endswith(azurerm_linux_virtual_machine.linux.id, "/virtualMachines/lnx01")
    error_message = "Rebuilding the DC must leave the Linux server alone."
  }
}
