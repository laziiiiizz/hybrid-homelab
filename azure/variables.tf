variable "subscription_id" {
  description = "Azure subscription to deploy into."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", var.subscription_id))
    error_message = "subscription_id must be a lowercase GUID."
  }
}

variable "location" {
  description = "Azure region for every lab resource."
  type        = string
  default     = "swedencentral"

  validation {
    # The Azure for Students policy denies deployments anywhere else
    condition     = contains(["swedencentral", "germanywestcentral", "francecentral", "belgiumcentral", "denmarkeast"], var.location)
    error_message = "location must be one of the regions the subscription policy allows."
  }
}

variable "admin_cidr" {
  description = "Public address of the admin workstation, e.g. 203.0.113.7/32. Only this range may reach SSH."
  type        = string

  validation {
    condition     = can(cidrhost(var.admin_cidr, 0)) && try(tonumber(split("/", var.admin_cidr)[1]) >= 29, false)
    error_message = "admin_cidr must be a CIDR of /29 or narrower; SSH is never opened to the internet."
  }
}

variable "ssh_public_key" {
  description = "OpenSSH public key for the Linux admin account."
  type        = string

  validation {
    condition     = can(regex("^ssh-(ed25519|rsa) ", var.ssh_public_key))
    error_message = "ssh_public_key must be an ssh-ed25519 or ssh-rsa public key."
  }
}

variable "address_space" {
  description = "Address space of the lab network."
  type        = string
  default     = "10.20.0.0/16"
}

variable "dc_size" {
  description = "Domain controller VM size."
  type        = string
  default     = "Standard_B2als_v2"

  validation {
    # 2-vCPU sizes keep both VMs under the 6-vCPU regional quota
    condition     = contains(["Standard_B2als_v2", "Standard_B2as_v2", "Standard_B2s_v2"], var.dc_size)
    error_message = "dc_size must be a 2-vCPU B v2 size."
  }
}

variable "linux_size" {
  description = "Linux VM size."
  type        = string
  default     = "Standard_B2ats_v2"

  validation {
    condition     = contains(["Standard_B2ats_v2", "Standard_B2als_v2", "Standard_B2ts_v2"], var.linux_size)
    error_message = "linux_size must be a 2-vCPU B v2 size."
  }
}

variable "domain_name" {
  description = "DNS name of the AD forest; matches LAB_DOMAIN used by ad/Sync-LabDirectory.ps1."
  type        = string
  default     = "corp.lab"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{0,14}\\.[a-z]{2,}$", var.domain_name))
    error_message = "domain_name must look like corp.lab (first label is the 15-character NetBIOS name)."
  }
}

variable "use_dc_dns" {
  description = "Point the network's DNS at the domain controller. Turn on only after AD DS is installed."
  type        = bool
  default     = false
}

variable "shutdown_time" {
  description = "Daily auto-shutdown time (HHmm) in shutdown_timezone, a safety net if destroy is forgotten."
  type        = string
  default     = "2200"

  validation {
    condition     = can(regex("^([01][0-9]|2[0-3])[0-5][0-9]$", var.shutdown_time))
    error_message = "shutdown_time must be HHmm, e.g. 2200."
  }
}

variable "shutdown_timezone" {
  description = "Windows time zone name for auto-shutdown."
  type        = string
  default     = "Eastern Standard Time"
}
