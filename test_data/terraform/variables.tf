# Input variables (synthetic example)

variable "env" {
  description = "Deployment environment"
  type        = string
  default     = "dev"
}

variable "location" {
  description = "Azure region"
  type        = string
  default     = "eastus2"
}

variable "api_signing_secret" {
  description = "Synthetic sensitive default value"
  type        = string
  sensitive   = true
  default     = "syntheticSensitiveDefault123"
}
