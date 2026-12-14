resource "azurerm_public_ip" "linux" {
  name                = "pip-lnx01"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  allocation_method   = "Static"
  sku                 = "Standard"
  tags                = local.tags
}

resource "azurerm_network_interface" "linux" {
  #checkov:skip=CKV_AZURE_119:The one jump host; the NSG only lets in SSH from admin_cidr
  name                = "nic-lnx01"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = local.tags

  ip_configuration {
    name                          = "primary"
    subnet_id                     = azurerm_subnet.servers.id
    private_ip_address_allocation = "Static"
    private_ip_address            = local.linux_ip
    public_ip_address_id          = azurerm_public_ip.linux.id
  }
}

resource "azurerm_linux_virtual_machine" "linux" {
  name                            = "vm-lnx01"
  computer_name                   = "lnx01"
  location                        = azurerm_resource_group.lab.location
  resource_group_name             = azurerm_resource_group.lab.name
  size                            = var.linux_size
  admin_username                  = "labadmin"
  disable_password_authentication = true
  allow_extension_operations      = false
  network_interface_ids           = [azurerm_network_interface.linux.id]
  encryption_at_host_enabled      = true
  secure_boot_enabled             = true
  vtpm_enabled                    = true
  tags                            = local.tags

  admin_ssh_key {
    username   = "labadmin"
    public_key = var.ssh_public_key
  }

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "Standard_LRS"
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = "ubuntu-24_04-lts"
    sku       = "server"
    version   = "latest"
  }

  boot_diagnostics {}

  # Boots after DNS points at the DC, so it never starts on Azure DNS
  depends_on = [azurerm_virtual_network_dns_servers.lab]
}

resource "azurerm_dev_test_global_vm_shutdown_schedule" "linux" {
  virtual_machine_id    = azurerm_linux_virtual_machine.linux.id
  location              = azurerm_resource_group.lab.location
  enabled               = true
  daily_recurrence_time = var.shutdown_time
  timezone              = var.shutdown_timezone
  tags                  = local.tags

  notification_settings {
    enabled = false
  }
}
