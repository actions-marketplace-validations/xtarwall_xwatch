param location string = resourceGroup().location
@secure()
param jwtSecret string

resource sa 'Microsoft.Storage/storageAccounts@2023-01-01' = {
  name: 'sasafe'
  location: location
  properties: {
    allowBlobPublicAccess: false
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
          sourceAddressPrefix: 'VirtualNetwork'
          destinationPortRange: '5432'
        }
      }
    ]
  }
}

resource reader 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid('reader')
  properties: {
    permissions: [
      {
        actions: [
          'Microsoft.Storage/*/read'
        ]
      }
    ]
  }
}

resource agw 'Microsoft.Network/applicationGateways@2023-04-01' = {
  name: 'agw'
  properties: {
    sku: {
      name: 'WAF_v2'
      tier: 'WAF_v2'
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
              secretRef: 'jwt-secret'
            }
          ]
        }
      ]
    }
  }
}
