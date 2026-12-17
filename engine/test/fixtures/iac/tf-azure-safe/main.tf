resource "azurerm_storage_account" "sa" {
  name                            = "sa"
  allow_nested_items_to_be_public = false
}

resource "azurerm_storage_container" "c" {
  name                  = "c"
  container_access_type = "private"
}

resource "azurerm_network_security_rule" "https" {
  name                   = "https"
  direction              = "Inbound"
  access                 = "Allow"
  protocol               = "Tcp"
  source_address_prefix  = "*"
  destination_port_range = "443"
}

resource "azurerm_network_security_rule" "rdp" {
  name                   = "rdp"
  direction              = "Inbound"
  access                 = "Allow"
  protocol               = "Tcp"
  source_address_prefix  = "10.0.0.0/8"
  destination_port_range = "3389"
}

resource "azurerm_role_definition" "reader" {
  name  = "reader"
  scope = data.azurerm_subscription.primary.id
  permissions {
    actions = ["Microsoft.Storage/*/read"]
  }
}

resource "azurerm_mssql_database" "db" {
  name                                = "db"
  transparent_data_encryption_enabled = true
}

resource "azurerm_application_gateway" "agw" {
  name = "agw"
  sku {
    name = "WAF_v2"
    tier = "WAF_v2"
  }
  frontend_ip_configuration {
    name                 = "public"
    public_ip_address_id = azurerm_public_ip.pip.id
  }
}

resource "azurerm_cdn_frontdoor_profile" "fd" {
  name     = "fd"
  sku_name = "Standard_AzureFrontDoor"
}

resource "azurerm_cdn_frontdoor_security_policy" "fd" {
  name = "fd"
}

resource "azurerm_linux_function_app" "fn" {
  name = "fn"
  app_settings = {
    "STORAGE_CONNECTION_STRING" = "@Microsoft.KeyVault(SecretUri=https://kv.vault.azure.net/secrets/conn/)"
    "LOG_LEVEL"                 = "info"
  }
}
