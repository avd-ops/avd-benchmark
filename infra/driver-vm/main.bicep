// Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.
// Hardened ephemeral driver VM aligned with Azure/FederalAVD Zero Trust and four-cloud standards.
// Credential boundary: callers pass adminPassword via Key Vault getSecret() or secureObject envelopes;
// secrets are never emitted in outputs, logs, or extension public settings.
// Zero hardcoded commercial endpoints: cloud suffixes resolve automatically from the deployment cloud.

@description('Azure region for the sandbox batch driver VM.')
param location string = resourceGroup().location

@description('VM name inside the sandbox batch resource group.')
param vmName string = 'vm-bm-driver-01'

@allowed([
  'Standard_D4s_v5'
  'Standard_D8s_v5'
  'Standard_D4as_v6'
  'Standard_D8as_v6'
  'Standard_NV4ads_V710_v5'
  'Standard_NV6ads_A10_v5'
])
@description('Approved driver VM size sized for 1 interactive session per driver VM (*_v6 SKUs require NVMe and Accelerated Networking).')
param vmSize string = 'Standard_D4s_v5'

@description('Subnet resource ID in the sandbox lab VNet.')
param subnetId string

@description('Local console account username (password sourced from Key Vault at bootstrap).')
param adminUsername string = 'bmdriver'

@secure()
@description('Initial bootstrap password rotated on first boot; never log or output.')
param adminPassword string

@allowed([
  'TrustedLaunch'
  'Standard'
  'ConfidentialVM'
])
@description('VM security type aligned with FederalAVD Zero Trust defaults.')
param securityType string = 'TrustedLaunch'

@description('Enable Encryption at Host for OS and temp disks.')
param encryptionAtHost bool = true

@description('Enable accelerated networking on the driver NIC.')
param acceleratedNetworking bool = true

@allowed([
  'SCSI'
  'NVMe'
])
@description('OS disk controller type (*_v6 SKUs are NVMe-only and enforce NVMe; confirm custom image NVMe capability).')
param diskControllerType string = endsWith(vmSize, '_v6') ? 'NVMe' : 'SCSI'

@description('Optional Disk Encryption Set resource ID for CMK-HSM encryption.')
param diskEncryptionSetResourceId string = ''

@description('Optional Availability Zone number (1, 2, or 3) to pin driver VMs alongside SUTs and sidecar.')
param availabilityZone string = ''

@description('Optional Compute Gallery image version resource ID for air-gapped or custom FederalAVD images.')
param galleryImageVersionResourceId string = ''

@description('Enable managed boot diagnostics for pre-flight troubleshooting.')
param enableBootDiagnostics bool = true

@description('Resource tags applied to the driver VM and NIC.')
param tags object = {}

@description('Optional sandbox batch identifier (avd-bm-batch-*) for driver fleet tagging and KV correlation.')
param batchId string = ''

@allowed([1])
@description('Interactive sessions per driver VM; strictly 1 per console desktop.')
param sessionsPerDriverVm int = 1

@minValue(1)
@maxValue(100)
@description('1-based index of this driver VM inside the batch fleet.')
param driverIndex int = 1

@description('Optional ephemeral batch Key Vault name used for driver auto-logon secret and mTLS CA.')
param batchKeyVaultName string = ''

@description('Optional Key Vault secret name holding the disposable bmdriver bootstrap password.')
param batchKeyVaultSecretName string = ''

@description('Deploy and attach a hardened batch NSG denying Internet inbound/outbound on the driver NIC.')
param enableNsg bool = false

@description('Private source CIDR prefixes (e.g., 10.x) permitted inbound when enableNsg is true.')
param nsgAllowedSourcePrefixes array = []

var useGalleryImage = !empty(galleryImageVersionResourceId)
var useCmk = !empty(diskEncryptionSetResourceId)
var useZone = !empty(availabilityZone)
var isV6Sku = endsWith(vmSize, '_v6')
var effectiveDiskControllerType = isV6Sku ? 'NVMe' : diskControllerType
var effectiveAcceleratedNetworking = isV6Sku ? true : acceleratedNetworking

var keyVaultDnsSuffix = environment().suffixes.keyvaultDns
var normalizedKvSuffix = startsWith(keyVaultDnsSuffix, '.') ? keyVaultDnsSuffix : '.${keyVaultDnsSuffix}'
var keyVaultUri = !empty(batchKeyVaultName) ? 'https://${batchKeyVaultName}${normalizedKvSuffix}' : ''
var keyVaultSecretUri = (!empty(batchKeyVaultName) && !empty(batchKeyVaultSecretName)) ? '${keyVaultUri}/secrets/${batchKeyVaultSecretName}' : ''

var batchMetadataTags = !empty(batchId)
  ? {
      batchId: batchId
      driverIndex: string(driverIndex)
      sessionsPerDriverVm: string(sessionsPerDriverVm)
    }
  : {}
var effectiveTags = union(tags, batchMetadataTags)

var nsgAllowInboundRules = !empty(nsgAllowedSourcePrefixes)
  ? [
      {
        name: 'AllowBatchPrivateInbound'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefixes: nsgAllowedSourcePrefixes
          sourcePortRange: '*'
          destinationAddressPrefix: 'VirtualNetwork'
          destinationPortRange: '*'
        }
      }
    ]
  : []

var nsgBaseRules = [
  {
    name: 'DenyInternetInbound'
    properties: {
      priority: 4096
      direction: 'Inbound'
      access: 'Deny'
      protocol: '*'
      sourceAddressPrefix: 'Internet'
      sourcePortRange: '*'
      destinationAddressPrefix: '*'
      destinationPortRange: '*'
    }
  }
  {
    name: 'AllowVnetOutbound'
    properties: {
      priority: 200
      direction: 'Outbound'
      access: 'Allow'
      protocol: '*'
      sourceAddressPrefix: 'VirtualNetwork'
      sourcePortRange: '*'
      destinationAddressPrefix: 'VirtualNetwork'
      destinationPortRange: '*'
    }
  }
  {
    name: 'DenyInternetOutbound'
    properties: {
      priority: 4096
      direction: 'Outbound'
      access: 'Deny'
      protocol: '*'
      sourceAddressPrefix: '*'
      sourcePortRange: '*'
      destinationAddressPrefix: 'Internet'
      destinationPortRange: '*'
    }
  }
]

var imageRef = useGalleryImage
  ? {
      id: galleryImageVersionResourceId
    }
  : {
      publisher: 'MicrosoftWindowsDesktop'
      offer: 'Windows-11'
      sku: 'win11-24h2-pro'
      version: 'latest'
    }

var managedDiskProps = useCmk
  ? {
      storageAccountType: 'Premium_LRS'
      diskEncryptionSet: {
        id: diskEncryptionSetResourceId
      }
    }
  : {
      storageAccountType: 'Premium_LRS'
    }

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

resource driverNsg 'Microsoft.Network/networkSecurityGroups@2023-11-01' = if (enableNsg) {
  name: '${vmName}-nsg'
  location: location
  tags: effectiveTags
  properties: {
    securityRules: concat(nsgAllowInboundRules, nsgBaseRules)
  }
}

resource nic 'Microsoft.Network/networkInterfaces@2023-11-01' = {
  name: '${vmName}-nic'
  location: location
  tags: effectiveTags
  properties: {
    enableAcceleratedNetworking: effectiveAcceleratedNetworking
    networkSecurityGroup: enableNsg ? { id: driverNsg.id } : null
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

resource vm 'Microsoft.Compute/virtualMachines@2024-03-01' = {
  name: vmName
  location: location
  tags: effectiveTags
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
      adminPassword: adminPassword
    }
    storageProfile: {
      diskControllerType: effectiveDiskControllerType
      imageReference: imageRef
      osDisk: {
        createOption: 'FromImage'
        deleteOption: 'Delete'
        managedDisk: managedDiskProps
      }
    }
    securityProfile: securityProfile
    diagnosticsProfile: {
      bootDiagnostics: {
        enabled: enableBootDiagnostics
      }
    }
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

output driverPrincipalId string = vm.identity.principalId
output driverVmId string = vm.id
output driverNicId string = nic.id
output securityType string = securityType
output encryptionAtHostEnabled bool = encryptionAtHost
output sessionsPerDriverVm int = sessionsPerDriverVm
output keyVaultUri string = keyVaultUri
output keyVaultSecretUri string = keyVaultSecretUri
output keyVaultDnsSuffix string = keyVaultDnsSuffix
