// Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.
// Standing guard and run-recorder infrastructure deployed into rg-avdbm-guard.
// Zero hardcoded commercial endpoints: all cloud suffixes resolve from the target Azure environment.
// Never enables locked WORM immutability; uses unlocked deleteRetentionPolicy + lifecycle auto-deletion.

targetScope = 'resourceGroup'

@description('Azure region for standing guard and recorder resources.')
param location string = resourceGroup().location

@description('Azure region for Layer 3 and Layer 4 Automation Accounts (defaults to location; override when regional Automation Account quota is already consumed by another standing workload).')
param automationLocation string = location

@minLength(3)
@maxLength(24)
@description('Globally unique name for the guard and recorder Storage account.')
param storageAccountName string

@description('Name of the User-Assigned Managed Identity attached to detached ACI runners.')
param uamiName string = 'id-avdbm-runner'

@description('Name of the Layer 3 deadline teardown Automation Account.')
param runsAutomationAccountName string = 'aa-avdbm-runs'

@description('Name of the Layer 4 stop-only ACI guard Automation Account.')
param guardAutomationAccountName string = 'aa-avdbm-guard'

@allowed([
  'single-sub'
  'two-sub'
])
@description('Guard subscription topology mode (two-sub recommended; single-sub adds CanNotDelete lock and optional Policy Deny).')
param guardTopology string = 'two-sub'

@description('Explicit opt-in allowing chained subscription-scope runner operations in single-sub mode when Policy Deny is active.')
param allowSingleSubSubscriptionScope bool = false

@description('Entra Object ID of the human operator or CI approval principal authorized to write approvals and attended canary records.')
param operatorObjectId string

@description('Optional subscription Policy Definition ID for two-pass single-sub Deny assignment onto rg-avdbm-guard.')
param singleSubDenyPolicyDefinitionId string = ''

@description('Optional VNet subnet resource IDs permitted to reach the guard Storage account; empty disables publicNetworkAccess unless allowCloudAutomationAndLocalAccess is true.')
param allowedSubnetIds array = []

@description('Explicit opt-in enabling Entra OAuth-only public network access to the guard Storage account for Azure Automation cloud sandboxes (Microsoft.Automation/automationAccounts is not on the Azure Storage trusted services list) and attended local workstations; default false keeps publicNetworkAccess Disabled unless allowedSubnetIds is populated.')
param allowCloudAutomationAndLocalAccess bool = false

@minValue(1)
@maxValue(365)
@description('Unlocked soft-delete retention days for guard Storage blobs and containers.')
param retentionDays int = 30

@minValue(1)
@maxValue(3650)
@description('Lifecycle auto-deletion age in days for blobs and previous versions in guard Storage.')
param lifecycleDeleteAfterDays int = 90

@description('Resource tags applied to standing guard and recorder resources.')
param tags object = {
  standing: 'true'
  workload: 'avd-benchmark-guard'
}

var storageBlobDataContributorRoleId = 'ba92f5b4-2d11-453d-a403-e96b0029c9fe'
var storageBlobDataReaderRoleId = '2a2b9908-6ea1-4ae2-8e65-a410df84e7d1'

// ABAC condition denying blob deletion while permitting read/write/append on Storage Blob Data Contributor.
// Storage Blob Data Contributor does not grant permanentDelete/action or deleteBlobVersion/action (ARM rejects
// ActionMatches clauses referencing actions outside the assigned role); blobService also sets allowPermanentDelete: false.
var noBlobDeleteCondition = '(!(ActionMatches{\'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete\'}))'

var virtualNetworkRules = [
  for subnetId in allowedSubnetIds: {
    id: subnetId
    action: 'Allow'
  }
]

var containerNameList = [
  'approvals'
  'records-attended'
  'records-detached'
  'detached-logs'
]

resource runnerIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: uamiName
  location: location
  tags: tags
}

resource guardStorage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: storageAccountName
  location: location
  tags: tags
  sku: {
    name: 'Standard_LRS'
  }
  kind: 'StorageV2'
  properties: {
    accessTier: 'Hot'
    allowSharedKeyAccess: false
    allowBlobPublicAccess: false
    allowCrossTenantReplication: false
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    publicNetworkAccess: (allowCloudAutomationAndLocalAccess || !empty(allowedSubnetIds)) ? 'Enabled' : 'Disabled'
    networkAcls: {
      defaultAction: allowCloudAutomationAndLocalAccess ? 'Allow' : 'Deny'
      bypass: 'AzureServices'
      virtualNetworkRules: virtualNetworkRules
    }
  }
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = {
  parent: guardStorage
  name: 'default'
  properties: {
    isVersioningEnabled: true
    deleteRetentionPolicy: {
      enabled: true
      days: retentionDays
      allowPermanentDelete: false
    }
    containerDeleteRetentionPolicy: {
      enabled: true
      days: retentionDays
    }
  }
}

resource lifecyclePolicy 'Microsoft.Storage/storageAccounts/managementPolicies@2023-05-01' = {
  parent: guardStorage
  name: 'default'
  properties: {
    policy: {
      rules: [
        {
          enabled: true
          name: 'autoDeleteOldGuardArtifacts'
          type: 'Lifecycle'
          definition: {
            actions: {
              baseBlob: {
                delete: {
                  daysAfterModificationGreaterThan: lifecycleDeleteAfterDays
                }
              }
              version: {
                delete: {
                  daysAfterCreationGreaterThan: lifecycleDeleteAfterDays
                }
              }
            }
            filters: {
              blobTypes: [
                'blockBlob'
                'appendBlob'
              ]
            }
          }
        }
      ]
    }
  }
}

resource approvalsContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobService
  name: 'approvals'
  properties: {
    publicAccess: 'None'
  }
}

resource recordsAttendedContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobService
  name: 'records-attended'
  properties: {
    publicAccess: 'None'
  }
}

resource recordsDetachedContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobService
  name: 'records-detached'
  properties: {
    publicAccess: 'None'
  }
}

resource detachedLogsContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobService
  name: 'detached-logs'
  properties: {
    publicAccess: 'None'
  }
}

// Operator write access to approvals, records-attended, and detached-logs (runner is denied records-attended and read-only on approvals).
resource operatorApprovalsRbac 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: approvalsContainer
  name: guid(approvalsContainer.id, operatorObjectId, storageBlobDataContributorRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataContributorRoleId)
    principalId: operatorObjectId
  }
}

resource operatorAttendedRbac 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: recordsAttendedContainer
  name: guid(recordsAttendedContainer.id, operatorObjectId, storageBlobDataContributorRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataContributorRoleId)
    principalId: operatorObjectId
  }
}

resource operatorDetachedLogsRbac 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: detachedLogsContainer
  name: guid(detachedLogsContainer.id, operatorObjectId, storageBlobDataContributorRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataContributorRoleId)
    principalId: operatorObjectId
  }
}

// Runner UAMI: Reader only on approvals; zero access on records-attended; ABAC no-delete Contributor on detached containers.
resource runnerApprovalsReaderRbac 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: approvalsContainer
  name: guid(approvalsContainer.id, runnerIdentity.id, storageBlobDataReaderRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataReaderRoleId)
    principalId: runnerIdentity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource runnerRecordsDetachedAbacRbac 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: recordsDetachedContainer
  name: guid(recordsDetachedContainer.id, runnerIdentity.id, storageBlobDataContributorRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataContributorRoleId)
    principalId: runnerIdentity.properties.principalId
    principalType: 'ServicePrincipal'
    conditionVersion: '2.0'
    condition: noBlobDeleteCondition
  }
}

resource runnerDetachedLogsAbacRbac 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: detachedLogsContainer
  name: guid(detachedLogsContainer.id, runnerIdentity.id, storageBlobDataContributorRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataContributorRoleId)
    principalId: runnerIdentity.properties.principalId
    principalType: 'ServicePrincipal'
    conditionVersion: '2.0'
    condition: noBlobDeleteCondition
  }
}

resource runsAutomationAccount 'Microsoft.Automation/automationAccounts@2023-11-01' = {
  name: runsAutomationAccountName
  location: automationLocation
  tags: tags
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    sku: {
      name: 'Basic'
    }
    publicNetworkAccess: false
    disableLocalAuth: true
  }
}

resource guardAutomationAccount 'Microsoft.Automation/automationAccounts@2023-11-01' = {
  name: guardAutomationAccountName
  location: automationLocation
  tags: tags
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    sku: {
      name: 'Basic'
    }
    publicNetworkAccess: false
    disableLocalAuth: true
  }
}

// Layer 3 Automation MI: ABAC no-delete Contributor on records-detached (keep-copy manifests) and detached-logs (rg-registry reads and deadline-progress writes).
resource runsRecordsDetachedAbacRbac 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: recordsDetachedContainer
  name: guid(recordsDetachedContainer.id, runsAutomationAccount.id, storageBlobDataContributorRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataContributorRoleId)
    principalId: runsAutomationAccount.identity.principalId
    principalType: 'ServicePrincipal'
    conditionVersion: '2.0'
    condition: noBlobDeleteCondition
  }
}

resource runsDetachedLogsAbacRbac 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: detachedLogsContainer
  name: guid(detachedLogsContainer.id, runsAutomationAccount.id, storageBlobDataContributorRoleId)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', storageBlobDataContributorRoleId)
    principalId: runsAutomationAccount.identity.principalId
    principalType: 'ServicePrincipal'
    conditionVersion: '2.0'
    condition: noBlobDeleteCondition
  }
}

// Single-subscription mode requires CanNotDelete lock on rg-avdbm-guard.
resource singleSubGuardLock 'Microsoft.Authorization/locks@2020-05-01' = if (guardTopology == 'single-sub') {
  name: 'lock-rg-avdbm-guard-cannot-delete'
  properties: {
    level: 'CanNotDelete'
    notes: 'Protects standing guard and recorder resources against accidental deletion in single-sub topology.'
  }
}

// Optional two-pass Policy Deny assignment when singleSubDenyPolicyDefinitionId is supplied explicitly.
resource singleSubDenyPolicyAssignment 'Microsoft.Authorization/policyAssignments@2024-04-01' = if (guardTopology == 'single-sub' && allowSingleSubSubscriptionScope && !empty(singleSubDenyPolicyDefinitionId)) {
  name: 'deny-avdbm-guard-mutation'
  properties: {
    policyDefinitionId: singleSubDenyPolicyDefinitionId
    displayName: 'Deny runner mutation of rg-avdbm-guard Automation, Storage, and RBAC'
    enforcementMode: 'Default'
  }
}

output runnerIdentityId string = runnerIdentity.id
output runnerPrincipalId string = runnerIdentity.properties.principalId
output storageAccountId string = guardStorage.id
output runsAutomationAccountId string = runsAutomationAccount.id
output runsAutomationPrincipalId string = runsAutomationAccount.identity.principalId
output guardAutomationAccountId string = guardAutomationAccount.id
output guardAutomationPrincipalId string = guardAutomationAccount.identity.principalId
output containerNames array = containerNameList
