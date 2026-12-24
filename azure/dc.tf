resource "random_password" "dc_admin" {
  length           = 24
  special          = true
  override_special = "!#%*-_=+"
  min_upper        = 2
  min_lower        = 2
  min_numeric      = 2
  min_special      = 2
}

# No public IP: the DC is reached through run-command or an SSH tunnel via the Linux VM
resource "azurerm_network_interface" "dc" {
  name                = "nic-dc01"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = local.tags

  ip_configuration {
    name                          = "primary"
    subnet_id                     = azurerm_subnet.servers.id
    private_ip_address_allocation = "Static"
    private_ip_address            = local.dc_ip
  }
}

resource "azurerm_windows_virtual_machine" "dc" {
  #checkov:skip=CKV_AZURE_50:DC has no public IP, so run-command is how it is managed
  name                       = "vm-dc01"
  computer_name              = "DC01"
  location                   = azurerm_resource_group.lab.location
  resource_group_name        = azurerm_resource_group.lab.name
  size                       = var.dc_size
  admin_username             = "labadmin"
  admin_password             = random_password.dc_admin.result
  network_interface_ids      = [azurerm_network_interface.dc.id]
  encryption_at_host_enabled = true
  secure_boot_enabled        = true
  vtpm_enabled               = true
  patch_mode                 = "AutomaticByPlatform"
  hotpatching_enabled        = true
  tags                       = local.tags

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "Standard_LRS"
  }

  source_image_reference {
    publisher = "MicrosoftWindowsServer"
    offer     = "WindowsServer"
    sku       = "2025-datacenter-azure-edition-smalldisk"
    version   = "latest"
  }

  boot_diagnostics {}
}

resource "random_password" "dsrm" {
  length           = 24
  special          = true
  override_special = "!#%*-_=+"
  min_upper        = 2
  min_lower        = 2
  min_numeric      = 2
  min_special      = 2
}

resource "azurerm_virtual_machine_run_command" "promote_dc" {
  name               = "promote-dc01"
  location           = azurerm_resource_group.lab.location
  virtual_machine_id = azurerm_windows_virtual_machine.dc.id
  tags               = local.tags

  source {
    script = file("${path.module}/../ad/Install-LabForest.ps1")
  }

  parameter {
    name  = "DomainName"
    value = var.domain_name
  }

  parameter {
    name  = "NetbiosName"
    value = upper(split(".", var.domain_name)[0])
  }

  # Protected parameters are encrypted in transit and never shown in run-command output
  protected_parameter {
    name  = "SafeModePassword"
    value = random_password.dsrm.result
  }
}

# Promotion returns before its delayed reboot; this keeps the next run-command off a VM that is going down
resource "time_sleep" "dc_reboot" {
  create_duration = "2m"

  depends_on = [azurerm_virtual_machine_run_command.promote_dc]
}

resource "azurerm_virtual_machine_run_command" "dc_dns" {
  name               = "dns-dc01"
  location           = azurerm_resource_group.lab.location
  virtual_machine_id = azurerm_windows_virtual_machine.dc.id
  tags               = local.tags

  source {
    script = file("${path.module}/../ad/Set-LabDns.ps1")
  }

  parameter {
    name  = "DomainName"
    value = var.domain_name
  }

  parameter {
    name  = "DcHostName"
    value = lower(azurerm_windows_virtual_machine.dc.computer_name)
  }

  parameter {
    name  = "DcIp"
    value = local.dc_ip
  }

  depends_on = [time_sleep.dc_reboot]
}

# Switched only once the DC answers AD DNS; before that the DC itself needs Azure DNS
resource "azurerm_virtual_network_dns_servers" "lab" {
  #checkov:skip=CKV_AZURE_182:Lab has one DC; Azure DNS as a backup would break AD lookups
  virtual_network_id = azurerm_virtual_network.lab.id
  dns_servers        = [local.dc_ip]

  depends_on = [azurerm_virtual_machine_run_command.dc_dns]
}

# Waits for the DNS check, which proves AD is answering before its policy is changed
resource "azurerm_virtual_machine_run_command" "account_policy" {
  name               = "account-policy-dc01"
  location           = azurerm_resource_group.lab.location
  virtual_machine_id = azurerm_windows_virtual_machine.dc.id
  tags               = local.tags

  source {
    script = file("${path.module}/../ad/Set-LabAccountPolicy.ps1")
  }

  depends_on = [azurerm_virtual_machine_run_command.dc_dns]
}

# Logs the failed Kerberos logons that name where a lockout came from
resource "azurerm_virtual_machine_run_command" "audit_policy" {
  name               = "audit-policy-dc01"
  location           = azurerm_resource_group.lab.location
  virtual_machine_id = azurerm_windows_virtual_machine.dc.id
  tags               = local.tags

  source {
    script = file("${path.module}/../ad/Set-LabAuditPolicy.ps1")
  }

  depends_on = [azurerm_virtual_machine_run_command.account_policy]
}

# Lets Prometheus on the Linux server see the DC's services and disks
resource "azurerm_virtual_machine_run_command" "windows_exporter" {
  name               = "windows-exporter-dc01"
  location           = azurerm_resource_group.lab.location
  virtual_machine_id = azurerm_windows_virtual_machine.dc.id
  tags               = local.tags

  source {
    script = file("${path.module}/../ad/Install-WindowsExporter.ps1")
  }

  parameter {
    name  = "AllowFrom"
    value = local.linux_ip
  }

  depends_on = [azurerm_virtual_machine_run_command.audit_policy]
}

# A deleted user can then be restored with its groups, without a backup or a reboot
resource "azurerm_virtual_machine_run_command" "recycle_bin" {
  name               = "recycle-bin-dc01"
  location           = azurerm_resource_group.lab.location
  virtual_machine_id = azurerm_windows_virtual_machine.dc.id
  tags               = local.tags

  source {
    script = file("${path.module}/../ad/Enable-LabRecycleBin.ps1")
  }

  depends_on = [azurerm_virtual_machine_run_command.windows_exporter]
}

# Sends the DC's Security log to Loki on the Linux server, which is built later in the same apply
resource "azurerm_virtual_machine_run_command" "alloy" {
  name               = "alloy-dc01"
  location           = azurerm_resource_group.lab.location
  virtual_machine_id = azurerm_windows_virtual_machine.dc.id
  tags               = local.tags

  source {
    script = file("${path.module}/../ad/Install-Alloy.ps1")
  }

  parameter {
    name  = "LokiAddress"
    value = local.linux_ip
  }

  parameter {
    name  = "ConfigBase64"
    value = filebase64("${path.module}/../monitoring/alloy/config.alloy")
  }

  parameter {
    name  = "PipelineBase64"
    value = filebase64("${path.module}/../monitoring/alloy/hl_pipeline.alloy")
  }

  depends_on = [azurerm_virtual_machine_run_command.recycle_bin]
}

resource "azurerm_dev_test_global_vm_shutdown_schedule" "dc" {
  virtual_machine_id    = azurerm_windows_virtual_machine.dc.id
  location              = azurerm_resource_group.lab.location
  enabled               = true
  daily_recurrence_time = var.shutdown_time
  timezone              = var.shutdown_timezone
  tags                  = local.tags

  notification_settings {
    enabled = false
  }
}
