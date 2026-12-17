resource "azurerm_storage_account" "sa" {
  name                            = "sa"
  allow_nested_items_to_be_public = true
}

resource "azurerm_storage_container" "c" {
  name                  = "c"
  container_access_type = "blob"
}

resource "azurerm_network_security_rule" "rdp" {
  name                        = "rdp"
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_address_prefix       = "*"
  destination_port_range      = "3389"
}

resource "azurerm_role_definition" "god" {
  name  = "god"
  scope = data.azurerm_subscription.primary.id
  permissions {
    actions = ["*"]
  }
}

resource "azurerm_mssql_database" "db" {
  name                                = "db"
  transparent_data_encryption_enabled = false
}

resource "azurerm_application_gateway" "agw" {
  name = "agw"
  sku {
    name = "Standard_v2"
    tier = "Standard_v2"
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

resource "azurerm_linux_function_app" "fn" {
  name = "fn"
  app_settings = {
    "STORAGE_CONNECTION_STRING" = "Canary-C0nn-Str1ng"
  }
}
