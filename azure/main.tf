locals {
  subnet_prefix = cidrsubnet(var.address_space, 8, 1)
  dc_ip         = cidrhost(local.subnet_prefix, 10)
  linux_ip      = cidrhost(local.subnet_prefix, 20)

  tags = {
    project     = "hybrid-homelab"
    env         = "lab"
    cost-center = "homelab"
  }
}

resource "azurerm_resource_group" "lab" {
  name     = "rg-homelab-lab"
  location = var.location
  tags     = local.tags
}

resource "azurerm_virtual_network" "lab" {
  #checkov:skip=CKV_AZURE_182:Lab has one DC; Azure DNS as a backup would break AD lookups
  name                = "vnet-homelab"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  address_space       = [var.address_space]
  dns_servers         = var.use_dc_dns ? [local.dc_ip] : []
  tags                = local.tags
}

resource "azurerm_subnet" "servers" {
  name                 = "snet-servers"
  resource_group_name  = azurerm_resource_group.lab.name
  virtual_network_name = azurerm_virtual_network.lab.name
  address_prefixes     = [local.subnet_prefix]
}

# Azure's default rules already deny other internet inbound and allow traffic inside the network
resource "azurerm_network_security_group" "servers" {
  name                = "nsg-servers"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = local.tags

  security_rule {
    name                       = "allow-ssh-from-admin"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = var.admin_cidr
    destination_address_prefix = local.linux_ip
  }
}

resource "azurerm_subnet_network_security_group_association" "servers" {
  subnet_id                 = azurerm_subnet.servers.id
  network_security_group_id = azurerm_network_security_group.servers.id
}
