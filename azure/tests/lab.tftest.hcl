mock_provider "azurerm" {}
mock_provider "random" {}
mock_provider "time" {}

variables {
  subscription_id = "00000000-0000-0000-0000-000000000000"
  admin_cidr      = "203.0.113.7/32"
  # Throwaway key: the provider checks it even with mocks; the private half was deleted
  ssh_public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINY/ctTgrX0dLJzwabPrRK1sATHDzbBEbUGpTsCBncPH plan-test-only"
}

run "dc_has_no_public_ip" {
  command = plan

  assert {
    condition     = alltrue([for c in azurerm_network_interface.dc.ip_configuration : c.public_ip_address_id == null])
    error_message = "The domain controller must not have a public IP."
  }
}

run "only_ssh_from_admin_is_allowed_in" {
  command = plan

  assert {
    condition     = length(azurerm_network_security_group.servers.security_rule) == 3
    error_message = "The NSG must have exactly three custom inbound rules: SSH, Loki allow, Loki deny."
  }

  assert {
    condition = alltrue([for r in azurerm_network_security_group.servers.security_rule :
      r.access != "Allow" || (r.destination_port_range == "22" && r.source_address_prefix == var.admin_cidr) ||
    (r.destination_port_range == "3100" && r.source_address_prefix == "${output.dc_private_ip}/32")])
    error_message = "Allowed inbound is only SSH from admin_cidr and Loki from the DC."
  }

  assert {
    condition = alltrue([for r in azurerm_network_security_group.servers.security_rule :
    !contains(["*", "Internet", "Any", "0.0.0.0/0"], r.source_address_prefix) || r.access == "Deny"])
    error_message = "No allow rule may take traffic from any address or the Internet."
  }
}

run "loki_accepts_only_the_dc_inside_the_vnet" {
  command = plan

  assert {
    condition = length([for r in azurerm_network_security_group.servers.security_rule : r
      if r.access == "Allow" && r.destination_port_range == "3100" &&
      r.source_address_prefix == "${output.dc_private_ip}/32" &&
    r.destination_address_prefix == azurerm_network_interface.linux.ip_configuration[0].private_ip_address]) == 1
    error_message = "Loki (3100) must be allowed from the DC address to LNX01 only."
  }

  assert {
    condition = length([for d in azurerm_network_security_group.servers.security_rule : d
      if d.access == "Deny" && d.destination_port_range == "3100" && d.source_address_prefix == "VirtualNetwork" &&
      alltrue([for a in azurerm_network_security_group.servers.security_rule :
    a.priority < d.priority if a.access == "Allow" && a.destination_port_range == "3100"])]) == 1
    error_message = "Every other VNet source must be denied 3100, after the DC allow rule."
  }
}

run "ssh_password_login_is_off" {
  command = plan

  assert {
    condition     = azurerm_linux_virtual_machine.linux.disable_password_authentication
    error_message = "Linux must accept SSH keys only."
  }
}

run "disks_encrypted_at_host" {
  command = plan

  assert {
    condition     = azurerm_windows_virtual_machine.dc.encryption_at_host_enabled && azurerm_linux_virtual_machine.linux.encryption_at_host_enabled
    error_message = "Both VMs must use encryption at host."
  }
}

run "dc_uses_platform_patching" {
  command = plan

  # Azure rejects any other patch mode for hotpatch-enabled Azure Edition images
  assert {
    condition     = azurerm_windows_virtual_machine.dc.patch_mode == "AutomaticByPlatform"
    error_message = "The DC image is hotpatch-enabled and needs patch_mode AutomaticByPlatform."
  }
}

run "dsrm_password_only_sent_protected" {
  command = plan

  assert {
    condition     = alltrue([for p in azurerm_virtual_machine_run_command.promote_dc.parameter : p.name != "SafeModePassword"])
    error_message = "The DSRM password must never be a plain run-command parameter."
  }

  assert {
    condition     = anytrue([for p in azurerm_virtual_machine_run_command.promote_dc.protected_parameter : p.name == "SafeModePassword"])
    error_message = "The DSRM password must be sent as a protected parameter."
  }

  assert {
    condition     = anytrue([for p in azurerm_virtual_machine_run_command.promote_dc.parameter : p.name == "NetbiosName" && p.value == "CORP"])
    error_message = "NetBIOS name must be the first label of domain_name in upper case."
  }
}

run "both_vms_shut_down_nightly" {
  command = plan

  assert {
    condition     = azurerm_dev_test_global_vm_shutdown_schedule.dc.enabled && azurerm_dev_test_global_vm_shutdown_schedule.linux.enabled
    error_message = "Both VMs need an auto-shutdown schedule."
  }
}

run "reverse_dns_points_at_the_dc" {
  command = plan

  assert {
    condition = { for p in azurerm_virtual_machine_run_command.dc_dns.parameter : p.name => p.value } == {
      DomainName = "corp.lab"
      DcHostName = "dc01"
      DcIp       = "10.20.1.10"
    }
    error_message = "The DNS run-command must name the DC by its lower-case host name and static address."
  }
}

run "account_policy_is_applied_by_script" {
  command = plan

  assert {
    condition     = azurerm_virtual_machine_run_command.account_policy.source[0].script == file("${path.module}/../ad/Set-LabAccountPolicy.ps1")
    error_message = "The DC must get its password and lockout policy from ad/Set-LabAccountPolicy.ps1."
  }

  assert {
    condition     = azurerm_virtual_machine_run_command.audit_policy.source[0].script == file("${path.module}/../ad/Set-LabAuditPolicy.ps1")
    error_message = "The DC must get its audit policy from ad/Set-LabAuditPolicy.ps1."
  }
}

run "dc_metrics_open_only_to_the_linux_server" {
  command = plan

  assert {
    condition     = { for p in azurerm_virtual_machine_run_command.windows_exporter.parameter : p.name => p.value } == { AllowFrom = "10.20.1.20" }
    error_message = "windows_exporter on the DC must accept scrapes only from the Linux server that runs Prometheus."
  }
}

run "recycle_bin_is_enabled_by_script" {
  command = plan

  assert {
    condition     = azurerm_virtual_machine_run_command.recycle_bin.source[0].script == file("${path.module}/../ad/Enable-LabRecycleBin.ps1")
    error_message = "The DC must turn on the AD Recycle Bin with ad/Enable-LabRecycleBin.ps1."
  }
}

run "dc_logs_go_to_the_linux_server" {
  command = plan

  assert {
    condition     = azurerm_virtual_machine_run_command.alloy.source[0].script == file("${path.module}/../ad/Install-Alloy.ps1")
    error_message = "The DC must get Alloy from ad/Install-Alloy.ps1."
  }

  assert {
    condition = { for p in azurerm_virtual_machine_run_command.alloy.parameter : p.name => p.value } == {
      LokiAddress    = "10.20.1.20"
      ConfigBase64   = filebase64("${path.module}/../monitoring/alloy/config.alloy")
      PipelineBase64 = filebase64("${path.module}/../monitoring/alloy/hl_pipeline.alloy")
    }
    error_message = "Alloy must send to the Linux server with the config files the replay tests."
  }
}

run "network_dns_is_the_dc" {
  command = plan

  assert {
    condition     = azurerm_virtual_network_dns_servers.lab.dns_servers == tolist(["10.20.1.10"])
    error_message = "The network must use the DC's static address for DNS."
  }
}

run "rejects_region_outside_policy" {
  command = plan

  variables {
    location = "eastus"
  }

  expect_failures = [var.location]
}

run "rejects_ssh_open_to_internet" {
  command = plan

  variables {
    admin_cidr = "0.0.0.0/0"
  }

  expect_failures = [var.admin_cidr]
}

run "rejects_admin_cidr_without_prefix" {
  command = plan

  variables {
    admin_cidr = "203.0.113.7"
  }

  expect_failures = [var.admin_cidr]
}

# Fallback when the AMD pool is out of capacity, as seen in swedencentral
run "accepts_intel_dc_size" {
  command = plan

  variables {
    dc_size = "Standard_B2ls_v2"
  }

  assert {
    condition     = azurerm_windows_virtual_machine.dc.size == "Standard_B2ls_v2"
    error_message = "Standard_B2ls_v2 is a 2-vCPU B v2 size and must be allowed for the DC."
  }
}

run "rejects_dc_size_over_quota" {
  command = plan

  variables {
    dc_size = "Standard_B4ls_v2"
  }

  expect_failures = [var.dc_size]
}
