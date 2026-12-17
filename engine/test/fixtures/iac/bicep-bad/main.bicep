param location string = resourceGroup().location

resource sa 'Microsoft.Storage/storageAccounts@2023-01-01' = {
  name: 'sabad'
  location: location
  properties: {
    allowBlobPublicAccess: true
  }
}

resource nsg 'Microsoft.Network/networkSecurityGroups@2023-04-01' = {
  name: 'nsg'
  location: location
  properties: {
    securityRules: [
      {
        name: 'db'
        properties: {
          direction: 'Inbound'
          access: 'Allow'
          protocol: '*'
          sourceAddressPrefix: '*'
          destinationPortRange: '5432'
        }
      }
    ]
  }
}

resource god 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid('god')
  properties: {
    permissions: [
      {
        actions: [
          '*'
        ]
      }
    ]
  }
}

resource agw 'Microsoft.Network/applicationGateways@2023-04-01' = {
  name: 'agw'
  properties: {
    sku: {
      name: 'Standard_v2'
      tier: 'Standard_v2'
    }
    frontendIPConfigurations: [
      {
        name: 'public'
        properties: {
          publicIPAddress: {
            id: pip.id
          }
        }
      }
    ]
  }
}

resource app 'Microsoft.App/containerApps@2023-05-01' = {
  name: 'api'
  properties: {
    template: {
      containers: [
        {
          name: 'api'
          env: [
            {
              name: 'JWT_SECRET'
              value: 'Canary-Jwt-S3cret'
            }
          ]
        }
      ]
    }
  }
}
