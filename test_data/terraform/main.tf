# Synthetic Terraform configuration for Azure Container Apps migration

locals {
  app_name        = "ca-${var.env}-orders"
  subscription_id = "11111111-2222-3333-4444-555555555555"
  env_resource_id = "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg-orders/providers/Microsoft.App/managedEnvironments/cae-orders"
  tags = {
    env   = var.env
    owner = "platform"
  }
}

/* Container Apps Managed Environment */
resource "azurerm_container_app_environment" "main" {
  name                       = "cae-${var.env}-orders"
  location                   = var.location
  resource_group_name        = azurerm_resource_group.main.name
  log_analytics_workspace_id = azurerm_log_analytics_workspace.main.id
  tags                       = local.tags
}

// Container App resource with padded attributes and a secret block
resource "azurerm_container_app" "orders" {
  name                         = local.app_name
  container_app_environment_id = azurerm_container_app_environment.main.id
  resource_group_name          = azurerm_resource_group.main.name
  revision_mode                = "Single"

  secret {
    name  = "db-password"
    value = "syntheticTfSecretValue"
  }

  template {
    container {
      name   = "orders-api"
      image  = "myacr.azurecr.io/orders-api:1.2.3"
      cpu    = 0.5
      memory = "1Gi"

      env {
        name  = "ARTIFACT_SAS_URL"
        value = "https://contosostorage.blob.core.windows.net/pkgs?sv=2023-11-03&sig=fakeTfSigValue"
      }

      env {
        name  = "APP_ENV"
        value = var.env
      }

      env {
        name  = "KEY_VAULT_NAME"
        value = "kv-${var.env}-orders"
      }
    }
  }
}
