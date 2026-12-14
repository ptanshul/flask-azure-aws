variable "resource_group_name" {
  default = "rg-ubuntu-vm"
}

variable "location" {
  default = "West US 2"

  validation {
    condition     = lower(var.location) != "east us"
    error_message = "Deployment to 'East US' is not allowed. Choose a different Azure region."
  }
}

variable "vm_name" {
  default = "ubuntu-vm"
}

variable "admin_username" {
  default = "azureuser"
}

variable "admin_password" {
  default   = "P@ssword1234!"
  sensitive = true
}
