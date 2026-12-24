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
  name                = "vnet-homelab"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  address_space       = [var.address_space]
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

  # Alloy on the DC pushes logs to Loki on LNX01; the default AllowVnetInBound would let any
  # VNet host in, so the deny below narrows Loki to the DC alone
  security_rule {
    name                       = "allow-loki-from-dc"
    priority                   = 200
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "3100"
    source_address_prefix      = "${local.dc_ip}/32"
    destination_address_prefix = local.linux_ip
  }

  security_rule {
    name                       = "deny-loki-from-other-vnet-hosts"
    priority                   = 210
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "3100"
    source_address_prefix      = "VirtualNetwork"
    destination_address_prefix = local.linux_ip
  }
}

resource "azurerm_subnet_network_security_group_association" "servers" {
  subnet_id                 = azurerm_subnet.servers.id
  network_security_group_id = azurerm_network_security_group.servers.id
}
