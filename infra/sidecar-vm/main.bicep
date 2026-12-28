// Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.
// Conditional on-demand Linux mock sidecar VM aligned with FederalAVD Zero Trust and four-cloud standards.
// Caller subnet constraint: the VNet subnet referenced by subnetId MUST disable default outbound internet access,
// associate sidecarRouteTableId (never set subnet-only outbound properties on the NIC resource), and reside inside
// the batch resource group (or dissociate before RG deletion) so route table deletion never fails with InUseRouteTableCannotBeDeleted.
// Zero hardcoded commercial endpoints: storage suffixes resolve automatically from environment().suffixes.storage.

targetScope = 'resourceGroup'

@description('Azure region for the sandbox batch sidecar VM.')
param location string = resourceGroup().location

@description('Sidecar VM name inside the sandbox batch resource group.')
param vmName string = 'vm-bm-sidecar-01'

@allowed([
  'Standard_B2s'
  'Standard_B2ats_v2'
  'Standard_D2s_v5'
  'Standard_D2as_v6'
])
@description('Small Linux VM size for the on-demand mock sidecar (Standard_D2as_v6 requires NVMe and Accelerated Networking).')
param vmSize string = 'Standard_B2s'

@allowed([
  'Ubuntu2404'
  'AzureLinux3'
])
@description('Linux distribution for the mock sidecar VM when not using a Compute Gallery image.')
param osDistribution string = 'Ubuntu2404'

@description('Subnet resource ID in the sandbox lab VNet (must disable default outbound internet access at the subnet level).')
param subnetId string

@description('Deploy the on-demand sidecar VM only when requiresSidecar is true.')
param deploySidecar bool = true

@description('Private IP prefixes (10.x / VNet CIDRs) of batch driver VMs permitted to reach sidecar ports.')
param driverPrivateIpPrefixes array = []

@description('Private IP prefixes (10.x / VNet CIDRs) of batch SUT VMs permitted to reach sidecar ports.')
param sutPrivateIpPrefixes array = []

@minValue(1024)
@maxValue(65535)
@description('TCP port for the mTLS mock responder endpoint.')
param sidecarPort int = 8443

@minValue(1024)
@maxValue(65535)
@description('TCP port for the secondary mTLS clock-calibration endpoint.')
param clockPort int = 8444

@description('Enable the opt-in VNet-local server-TLS browser mock listener on the sidecar VM.')
param enableBrowserMock bool = false

@minValue(1)
@maxValue(65535)
@description('TCP port for the server-TLS browser mock listener (must differ from sidecarPort and clockPort).')
param browserPort int = 443

@description('Deploy an ephemeral Private DNS Zone (internal.example.com) linked to the lab VNet with an A record for the sidecar.')
param enablePrivateDnsZone bool = false

@allowed([
  'internal.example.com'
])
@description('Pinned Private DNS Zone name for VNet-local browser mock resolution.')
param privateDnsZoneName string = 'internal.example.com'

@description('VNet resource ID linked to the Private DNS Zone when enablePrivateDnsZone is true.')
param privateDnsVnetId string = ''

@description('DNS A-record name created inside the Private DNS Zone when enablePrivateDnsZone is true.')
param privateDnsRecordName string = 'mock'

@description('Optional Availability Zone number (1, 2, or 3) matching driver VMs and SUTs.')
param availabilityZone string = ''

@description('Local Linux administrative username (SSH key auth only).')
param adminUsername string = 'bmsidecar'

@secure()
@description('SSH public key for Linux administration; password authentication is disabled.')
param sshPublicKey string

@secure()
@description('Optional base64-encoded cloud-init customData (< 64 KiB).')
param customDataBase64 string = ''

@description('Optional batch-scoped storage account name for offline PE payload staging.')
param bootstrapStorageAccountName string = ''

@description('Optional Compute Gallery image version resource ID for air-gapped or custom images.')
param galleryImageVersionResourceId string = ''

@allowed([
  'TrustedLaunch'
  'Standard'
  'ConfidentialVM'
])
@description('VM security type aligned with FederalAVD Zero Trust defaults.')
param securityType string = 'TrustedLaunch'

@description('Enable Encryption at Host for OS and temp disks.')
param encryptionAtHost bool = true

@description('Optional Disk Encryption Set resource ID for CMK-HSM encryption.')
param diskEncryptionSetResourceId string = ''

@description('Resource tags applied to the sidecar VM, NIC, NSG, and route table.')
param tags object = {}

var useZone = !empty(availabilityZone)
var useGalleryImage = !empty(galleryImageVersionResourceId)
var useCmk = !empty(diskEncryptionSetResourceId)
var isV6Sku = endsWith(vmSize, '_v6')
var allowedClientPrefixes = concat(driverPrivateIpPrefixes, sutPrivateIpPrefixes)

var imageRef = useGalleryImage
  ? {
      id: galleryImageVersionResourceId
    }
  : (osDistribution == 'AzureLinux3'
      ? {
          publisher: 'MicrosoftCBLMariner'
          offer: 'azure-linux-3'
          sku: 'azure-linux-3-gen2'
          version: 'latest'
        }
      : {
          publisher: 'Canonical'
          offer: 'ubuntu-24_04-lts'
          sku: 'server'
          version: 'latest'
        })

var managedDiskProps = useCmk
  ? {
      storageAccountType: 'StandardSSD_LRS'
      diskEncryptionSet: {
        id: diskEncryptionSetResourceId
      }
    }
  : {
      storageAccountType: 'StandardSSD_LRS'
    }

var baseStorageProfile = {
  imageReference: imageRef
  osDisk: {
    createOption: 'FromImage'
    deleteOption: 'Delete'
    managedDisk: managedDiskProps
  }
}

var storageProfile = isV6Sku
  ? union(baseStorageProfile, {
      diskControllerType: 'NVMe'
    })
  : baseStorageProfile

var securityProfile = securityType == 'Standard'
  ? {
      encryptionAtHost: encryptionAtHost
    }
  : {
      securityType: securityType
      encryptionAtHost: encryptionAtHost
      uefiSettings: {
        secureBootEnabled: true
        vTpmEnabled: true
      }
    }

var rawStorageSuffix = environment().suffixes.storage
var normalizedStorageSuffix = startsWith(rawStorageSuffix, '.') ? rawStorageSuffix : '.${rawStorageSuffix}'
var storageUri = !empty(bootstrapStorageAccountName) ? 'https://${bootstrapStorageAccountName}.blob${normalizedStorageSuffix}' : ''

var inboundAllowRules = !empty(allowedClientPrefixes)
  ? [
      {
        name: 'AllowSidecarFromBatchClients'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourcePortRange: '*'
          destinationPortRanges: [
            string(sidecarPort)
            string(clockPort)
          ]
          sourceAddressPrefixes: allowedClientPrefixes
          destinationAddressPrefix: 'VirtualNetwork'
        }
      }
    ]
  : []

var browserMockAllowRules = enableBrowserMock && !empty(sutPrivateIpPrefixes)
  ? [
      {
        name: 'AllowBrowserMockFromSut'
        properties: {
          priority: 110
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourcePortRange: '*'
          destinationPortRange: string(browserPort)
          sourceAddressPrefixes: sutPrivateIpPrefixes
          destinationAddressPrefix: 'VirtualNetwork'
        }
      }
    ]
  : []

var baseNsgRules = [
  {
    name: 'DenyAllInbound'
    properties: {
      priority: 4096
      direction: 'Inbound'
      access: 'Deny'
      protocol: '*'
      sourcePortRange: '*'
      destinationPortRange: '*'
      sourceAddressPrefix: '*'
      destinationAddressPrefix: '*'
    }
  }
  {
    name: 'AllowVirtualNetworkOutbound'
    properties: {
      priority: 100
      direction: 'Outbound'
      access: 'Allow'
      protocol: '*'
      sourcePortRange: '*'
      destinationPortRange: '*'
      sourceAddressPrefix: 'VirtualNetwork'
      destinationAddressPrefix: 'VirtualNetwork'
    }
  }
  {
    name: 'DenyInternetOutbound'
    properties: {
      priority: 4000
      direction: 'Outbound'
      access: 'Deny'
      protocol: '*'
      sourcePortRange: '*'
      destinationPortRange: '*'
      sourceAddressPrefix: '*'
      destinationAddressPrefix: 'Internet'
    }
  }
]

resource routeTable 'Microsoft.Network/routeTables@2023-11-01' = if (deploySidecar) {
  name: '${vmName}-rt'
  location: location
  tags: tags
  properties: {
    disableBgpRoutePropagation: true
    routes: [
      {
        name: 'deny-default-internet'
        properties: {
          addressPrefix: '0.0.0.0/0'
          nextHopType: 'None'
        }
      }
    ]
  }
}

resource nsg 'Microsoft.Network/networkSecurityGroups@2023-11-01' = if (deploySidecar) {
  name: '${vmName}-nsg'
  location: location
  tags: tags
  properties: {
    securityRules: concat(inboundAllowRules, browserMockAllowRules, baseNsgRules)
  }
}

resource nic 'Microsoft.Network/networkInterfaces@2023-11-01' = if (deploySidecar) {
  name: '${vmName}-nic'
  location: location
  tags: tags
  properties: {
    enableAcceleratedNetworking: isV6Sku
    networkSecurityGroup: {
      id: nsg.id
    }
    ipConfigurations: [
      {
        name: 'ipconfig1'
        properties: {
          privateIPAllocationMethod: 'Dynamic'
          subnet: {
            id: subnetId
          }
        }
      }
    ]
  }
}

resource vm 'Microsoft.Compute/virtualMachines@2024-03-01' = if (deploySidecar) {
  name: vmName
  location: location
  tags: tags
  zones: useZone ? [availabilityZone] : null
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    hardwareProfile: {
      vmSize: vmSize
    }
    osProfile: {
      computerName: vmName
      adminUsername: adminUsername
      linuxConfiguration: {
        disablePasswordAuthentication: true
        ssh: {
          publicKeys: [
            {
              path: '/home/${adminUsername}/.ssh/authorized_keys'
              keyData: sshPublicKey
            }
          ]
        }
      }
      customData: !empty(customDataBase64) ? customDataBase64 : null
    }
    storageProfile: storageProfile
    securityProfile: securityProfile
    networkProfile: {
      networkInterfaces: [
        {
          id: nic.id
          properties: {
            deleteOption: 'Delete'
          }
        }
      ]
    }
  }
}

resource privateDnsZone 'Microsoft.Network/privateDnsZones@2020-06-01' = if (deploySidecar && enablePrivateDnsZone) {
  name: privateDnsZoneName
  location: 'global'
  tags: tags
}

resource privateDnsVnetLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2020-06-01' = if (deploySidecar && enablePrivateDnsZone && !empty(privateDnsVnetId)) {
  parent: privateDnsZone
  name: '${vmName}-vnet-link'
  location: 'global'
  tags: tags
  properties: {
    registrationEnabled: false
    virtualNetwork: {
      id: privateDnsVnetId
    }
  }
}

resource privateDnsARecord 'Microsoft.Network/privateDnsZones/A@2020-06-01' = if (deploySidecar && enablePrivateDnsZone) {
  parent: privateDnsZone
  name: privateDnsRecordName
  properties: {
    ttl: 60
    aRecords: [
      {
        ipv4Address: nic.?properties.ipConfigurations[0].properties.privateIPAddress ?? ''
      }
    ]
  }
}

output deployed bool = deploySidecar
output sidecarPrincipalId string = deploySidecar ? (vm.?identity.?principalId ?? '') : ''
output sidecarVmId string = deploySidecar ? vm.id : ''
output sidecarNsgId string = deploySidecar ? nsg.id : ''
output sidecarRouteTableId string = deploySidecar ? routeTable.id : ''
output sidecarPrivateIp string = deploySidecar ? (nic.?properties.ipConfigurations[0].properties.privateIPAddress ?? '') : ''
output browserMockUrl string = (deploySidecar && enableBrowserMock) ? 'https://${privateDnsRecordName}.${privateDnsZoneName}/' : ''
output privateDnsZoneId string = (deploySidecar && enablePrivateDnsZone) ? privateDnsZone.id : ''
output sidecarPort int = sidecarPort
output clockPort int = clockPort
output storageUri string = storageUri
