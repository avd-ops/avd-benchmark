// Personal project, not for production, as is; not affiliated with the author's employer, Liquidware or Microsoft. MIT.
// Hardened ephemeral driver VM aligned with Azure/FederalAVD Zero Trust and four-cloud standards.
// Credential boundary: callers pass adminPassword via Key Vault getSecret() or secureObject envelopes;
// secrets are never emitted in outputs, logs, or extension public settings.
// Zero hardcoded commercial endpoints: cloud suffixes resolve automatically from the deployment cloud.

@description('Azure region for the sandbox batch driver VM.')
param location string = resourceGroup().location

@description('VM name inside the sandbox batch resource group.')
param vmName string = 'vm-bm-driver-01'

@description('Active C32 VM size sized for 1 interactive session per driver VM.')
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
@description('OS disk controller type (confirm VM SKU and image compatibility).')
param diskControllerType string = 'SCSI'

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

var useGalleryImage = !empty(galleryImageVersionResourceId)
var useCmk = !empty(diskEncryptionSetResourceId)
var useZone = !empty(availabilityZone)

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

resource nic 'Microsoft.Network/networkInterfaces@2023-11-01' = {
  name: '${vmName}-nic'
  location: location
  tags: tags
  properties: {
    enableAcceleratedNetworking: acceleratedNetworking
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
      adminPassword: adminPassword
    }
    storageProfile: {
      diskControllerType: diskControllerType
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
output securityType string = securityType
output encryptionAtHostEnabled bool = encryptionAtHost
