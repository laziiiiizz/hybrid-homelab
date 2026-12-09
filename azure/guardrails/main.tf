terraform {
  required_version = ">= 1.9"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 5.16"
    }
  }
}

provider "azurerm" {
  features {}
  subscription_id = var.subscription_id
}

variable "subscription_id" {
  description = "Azure subscription the budget watches."
  type        = string
}

variable "alert_email" {
  description = "Where budget alerts are sent."
  type        = string
}

variable "monthly_limit" {
  description = "Monthly budget in USD."
  type        = number
  default     = 20
}

variable "start_date" {
  description = "First day of the first budget month, RFC 3339 (Azure requires the first of a month)."
  type        = string
  default     = "2026-12-01T00:00:00Z"
}

# Kept apart from the lab root so destroying the lab never removes its cost alarm
resource "azurerm_consumption_budget_subscription" "lab" {
  name            = "budget-homelab"
  subscription_id = "/subscriptions/${var.subscription_id}"
  amount          = var.monthly_limit
  time_grain      = "Monthly"

  time_period {
    start_date = var.start_date
  }

  notification {
    enabled        = true
    operator       = "GreaterThan"
    threshold      = 50
    threshold_type = "Actual"
    contact_emails = [var.alert_email]
  }

  notification {
    enabled        = true
    operator       = "GreaterThan"
    threshold      = 90
    threshold_type = "Actual"
    contact_emails = [var.alert_email]
  }

  notification {
    enabled        = true
    operator       = "GreaterThan"
    threshold      = 100
    threshold_type = "Forecasted"
    contact_emails = [var.alert_email]
  }
}
