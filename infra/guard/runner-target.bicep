// Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.
// Target subscription RBAC, custom Layer 3/4 roles, 4-dimension ABAC delegation, and single-sub Guard Policy Deny.
// Zero hardcoded commercial endpoints: cloud endpoints resolve from the deployment environment.

targetScope = 'subscription'

@description('Principal ID (Object ID) of id-avdbm-runner UAMI.')
param runnerPrincipalId string

@description('System-assigned Principal ID of aa-avdbm-runs Automation Account (Layer 3 deadline teardown).')
param runsAutomationPrincipalId string

@description('System-assigned Principal ID of aa-avdbm-guard Automation Account (Layer 4 stop-only ACI guard).')
param guardAutomationPrincipalId string

@allowed([
  'single-sub'
  'two-sub'
])
@description('Guard subscription topology mode (two-sub recommended; single-sub requires Policy Deny for subscription scope).')
param guardTopology string = 'two-sub'

@description('Explicit opt-in for chained subscription-scope runner roles in single-sub mode alongside Policy Deny.')
param allowSingleSubSubscriptionScope bool = false

@description('Standing guard and recorder resource group name, excluded from runner write/delete access.')
param guardResourceGroupName string = 'rg-avdbm-guard'

@description('Sandbox batch resource group name (avd-bm-batch-*) receiving ExternalAttach fleet resources.')
param batchResourceGroupName string

@description('Optional detached ACI runner resource group name (rg-avdbm-runner-*); when empty, Start-AvdDetachedRun assigns Layer 4 role per run.')
param runnerResourceGroupName string = ''

@description('Optional external SUT resource group name for ExternalAttach read-only/standard-pool attachment.')
param sutResourceGroupName string = ''

@allowed([
  'standard'
  'automated'
])
@description('Target AVD host pool management mode; automated pools strictly omit Virtual Machine Contributor and runCommand permissions.')
param hostPoolManagement string = 'standard'

@description('Enable 4-dimension ABAC-conditioned Role Based Access Control Administrator at subscription scope for chained deployments.')
param enableChainedSubscriptionScope bool = false

@description('Include chained FederalAVD teardown permissions (locks, Backup, ANF, Key Vault purge) on the Layer 3 custom role.')
param includeChainedFederalAvdTeardown bool = false

@description('Pre-approved ServicePrincipal object IDs permitted as assignees under 4-dimension ABAC RBAC delegation.')
param approvedAssigneePrincipalIds array = []

var contributorRoleId = 'b24988ac-6180-42a0-ab88-20f7382dd24c'
var readerRoleId = 'acdd72a7-3385-48ef-bd42-f606fba81ae7'
var vmContributorRoleId = '9980e02c-c2be-4d73-94e8-173b1dc7cf3c'
var ownerRoleId = '8e3af657-a8ff-443c-a75c-2fe8c4bcb635'
var userAccessAdminRoleId = '18d7d88d-d35e-4fb5-a5c3-7773c20a72d9'
var rbacAdminRoleId = 'f58310d9-a9f6-439a-9e8d-f62e7b41a168'

// Allowlisted role GUIDs aligned with contracts/runner-assignable-roles.json (excludes Owner, User Access Admin, RBAC Admin).
var allowlistedRoleGuids = 'b24988ac-6180-42a0-ab88-20f7382dd24c, acdd72a7-3385-48ef-bd42-f606fba81ae7, ba92f5b4-2d11-453d-a403-e96b0029c9fe, 2a2b9908-6ea1-4ae2-8e65-a410df84e7d1, 4633458b-17de-408a-b874-0445c86b69e6, 14b46e9e-c2b7-41b4-b07b-48a6ebf60603, 9980e02c-c2be-4d73-94e8-173b1dc7cf3c, 4d97b98b-1d4f-4787-a291-c67834d212e7, f1a07417-d97a-45cb-824c-7a7467783830'
var approvedAssigneeGuidList = join(approvedAssigneePrincipalIds, ', ')

// Exact Microsoft Learn two-clause ABAC format: write uses ONLY @Request[...]; delete uses ONLY @Resource[...].
// Scope isolation is enforced via RG-scoped deployments and Azure Policy Deny (no invalid resourceGroups:name attribute).
var rbacAbacCondition = '((!(ActionMatches{\'Microsoft.Authorization/roleAssignments/write\'})) OR (@Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {${allowlistedRoleGuids}} AND @Request[Microsoft.Authorization/roleAssignments:PrincipalType] StringEqualsIgnoreCase \'ServicePrincipal\' AND @Request[Microsoft.Authorization/roleAssignments:PrincipalId] ForAnyOfAnyValues:GuidEquals {${approvedAssigneeGuidList}} AND @Request[Microsoft.Authorization/roleAssignments:PrincipalId] ForAnyOfAllValues:GuidNotEquals {${runnerPrincipalId}})) AND ((!(ActionMatches{\'Microsoft.Authorization/roleAssignments/delete\'})) OR (@Resource[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {${allowlistedRoleGuids}} AND @Resource[Microsoft.Authorization/roleAssignments:PrincipalType] StringEqualsIgnoreCase \'ServicePrincipal\' AND @Resource[Microsoft.Authorization/roleAssignments:PrincipalId] ForAnyOfAnyValues:GuidEquals {${approvedAssigneeGuidList}} AND @Resource[Microsoft.Authorization/roleAssignments:PrincipalId] ForAnyOfAllValues:GuidNotEquals {${runnerPrincipalId}}))'

var baseDeadlineActions = [
  'Microsoft.Resources/subscriptions/resourceGroups/read'
  'Microsoft.Resources/subscriptions/resourceGroups/resources/read'
  'Microsoft.Resources/subscriptions/resourceGroups/delete'
  'Microsoft.Compute/virtualMachines/read'
  'Microsoft.Compute/virtualMachines/deallocate/action'
]

var chainedFederalAvdTeardownActions = [
  'Microsoft.Authorization/locks/read'
  'Microsoft.Authorization/locks/delete'
  'Microsoft.RecoveryServices/vaults/read'
  'Microsoft.RecoveryServices/vaults/delete'
  'Microsoft.RecoveryServices/vaults/backupFabrics/protectionContainers/protectedItems/read'
  'Microsoft.RecoveryServices/vaults/backupFabrics/protectionContainers/protectedItems/delete'
  'Microsoft.RecoveryServices/vaults/backupFabrics/protectionContainers/delete'
  'Microsoft.DataProtection/backupVaults/read'
  'Microsoft.DataProtection/backupVaults/delete'
  'Microsoft.DataProtection/backupVaults/backupInstances/read'
  'Microsoft.DataProtection/backupVaults/backupInstances/delete'
  'Microsoft.DesktopVirtualization/hostPools/read'
  'Microsoft.DesktopVirtualization/hostPools/delete'
  'Microsoft.DesktopVirtualization/applicationGroups/read'
  'Microsoft.DesktopVirtualization/applicationGroups/delete'
  'Microsoft.DesktopVirtualization/scalingPlans/read'
  'Microsoft.DesktopVirtualization/scalingPlans/delete'
  'Microsoft.DesktopVirtualization/hostPools/sessionHostConfigurations/read'
  'Microsoft.DesktopVirtualization/hostPools/sessionHostConfigurations/delete'
  'Microsoft.DesktopVirtualization/hostPools/sessionHostManagements/read'
  'Microsoft.DesktopVirtualization/hostPools/sessionHostManagements/controlSessionHostProvisioning/action'
  'Microsoft.DesktopVirtualization/hostPools/sessionHostManagements/controlSessionHostUpdate/action'
  'Microsoft.OperationalInsights/workspaces/read'
  'Microsoft.OperationalInsights/workspaces/delete'
  'Microsoft.NetApp/netAppAccounts/read'
  'Microsoft.NetApp/netAppAccounts/capacityPools/read'
  'Microsoft.NetApp/netAppAccounts/capacityPools/volumes/read'
  'Microsoft.NetApp/netAppAccounts/capacityPools/volumes/delete'
  'Microsoft.NetApp/netAppAccounts/capacityPools/delete'
  'Microsoft.NetApp/netAppAccounts/delete'
  'Microsoft.KeyVault/vaults/read'
  'Microsoft.KeyVault/vaults/delete'
  'Microsoft.KeyVault/locations/deletedVaults/read'
  'Microsoft.KeyVault/locations/deletedVaults/purge/action'
  'Microsoft.KeyVault/managedHSMs/read'
  'Microsoft.KeyVault/managedHSMs/delete'
  'Microsoft.KeyVault/locations/deletedManagedHSMs/read'
  'Microsoft.KeyVault/locations/deletedManagedHSMs/purge/action'
  'Microsoft.Authorization/policyAssignments/read'
  'Microsoft.Authorization/policyAssignments/delete'
  'Microsoft.Authorization/policyDefinitions/read'
  'Microsoft.Authorization/policyDefinitions/delete'
  'Microsoft.Authorization/roleAssignments/read'
  'Microsoft.Authorization/roleAssignments/delete'
]

var deadlineRoleActions = includeChainedFederalAvdTeardown ? concat(baseDeadlineActions, chainedFederalAvdTeardownActions) : baseDeadlineActions

var batchRgId = subscriptionResourceId('Microsoft.Resources/resourceGroups', batchResourceGroupName)
var sutRgId = !empty(sutResourceGroupName) ? subscriptionResourceId('Microsoft.Resources/resourceGroups', sutResourceGroupName) : ''
var deployChainedDeadlineSubScope = enableChainedSubscriptionScope && includeChainedFederalAvdTeardown && (guardTopology == 'two-sub' || allowSingleSubSubscriptionScope)
var perRgDeadlineScopes = (!empty(sutResourceGroupName) && includeChainedFederalAvdTeardown) ? [
  batchRgId
  sutRgId
] : [
  batchRgId
]
var deadlineAssignableScopes = deployChainedDeadlineSubScope ? [
  subscription().id
] : perRgDeadlineScopes

var guardStopAssignableScopes = !empty(runnerResourceGroupName) ? [
  subscriptionResourceId('Microsoft.Resources/resourceGroups', runnerResourceGroupName)
] : [
  subscription().id
]

var batchSafe = toLower(batchResourceGroupName) != toLower(guardResourceGroupName)
var sutSafe = !empty(sutResourceGroupName) && toLower(sutResourceGroupName) != toLower(guardResourceGroupName)
var runnerRgSafe = !empty(runnerResourceGroupName) && toLower(runnerResourceGroupName) != toLower(guardResourceGroupName)
var canDeployChainedSubScope = enableChainedSubscriptionScope && !empty(approvedAssigneePrincipalIds) && (guardTopology == 'two-sub' || allowSingleSubSubscriptionScope)
var deploySingleSubGuardPolicy = guardTopology == 'single-sub' && allowSingleSubSubscriptionScope

resource deadlineTeardownRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: deployChainedDeadlineSubScope ? guid(subscription().id, 'avdbm-layer3-deadline-teardown', string(includeChainedFederalAvdTeardown), 'sub') : guid(subscription().id, 'avdbm-layer3-deadline-teardown', string(includeChainedFederalAvdTeardown))
  properties: {
    roleName: deployChainedDeadlineSubScope ? 'AVD Benchmark Layer 3 Chained Subscription Deadline Teardown' : (includeChainedFederalAvdTeardown ? 'AVD Benchmark Layer 3 Chained Deadline Teardown' : 'AVD Benchmark Layer 3 Deadline Teardown')
    description: 'Layer 3 deadline teardown role for aa-avdbm-runs scoped to registered batch and opted-in lab resource groups (or subscription when chained subscription scope is explicitly opted in).'
    type: 'CustomRole'
    permissions: [
      {
        actions: deadlineRoleActions
        notActions: []
        dataActions: []
        notDataActions: []
      }
    ]
    assignableScopes: deadlineAssignableScopes
  }
}

resource guardStopOnlyRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: guid(subscription().id, 'avdbm-layer4-guard-stop-only')
  properties: {
    roleName: 'AVD Benchmark Layer 4 ACI Stop-Only Guard'
    description: 'Layer 4 stop-only role for aa-avdbm-guard: allows reading and stopping ACI container groups without delete permission.'
    type: 'CustomRole'
    permissions: [
      {
        actions: [
          'Microsoft.ContainerInstance/containerGroups/read'
          'Microsoft.ContainerInstance/containerGroups/stop/action'
        ]
        notActions: []
        dataActions: []
        notDataActions: []
      }
    ]
    assignableScopes: guardStopAssignableScopes
  }
}

// RG-scoped ExternalAttach RBAC for avd-bm-batch-* (Contributor for runner + Layer 3 Deadline role for aa-avdbm-runs).
module batchRgRunnerContributorRbac './modules/rg-role-assignment.bicep' = if (batchSafe) {
  name: 'avdbm-batch-contrib-${uniqueString(subscription().id, batchResourceGroupName, runnerPrincipalId)}'
  scope: resourceGroup(batchResourceGroupName)
  params: {
    assignmentName: guid(batchRgId, runnerPrincipalId, contributorRoleId)
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', contributorRoleId)
    principalId: runnerPrincipalId
  }
}

module batchRgDeadlineRbac './modules/rg-role-assignment.bicep' = if (batchSafe && !deployChainedDeadlineSubScope) {
  name: 'avdbm-batch-deadline-${uniqueString(subscription().id, batchResourceGroupName, runsAutomationPrincipalId)}'
  scope: resourceGroup(batchResourceGroupName)
  params: {
    assignmentName: guid(batchRgId, runsAutomationPrincipalId, deadlineTeardownRole.name)
    roleDefinitionId: deadlineTeardownRole.id
    principalId: runsAutomationPrincipalId
  }
}

// RG-scoped ExternalAttach RBAC for SUT RG: Reader always; VM Contributor omitted for automated host pools.
module sutRgReaderRbac './modules/rg-role-assignment.bicep' = if (sutSafe) {
  name: 'avdbm-sut-reader-${uniqueString(subscription().id, sutResourceGroupName, runnerPrincipalId)}'
  scope: resourceGroup(sutResourceGroupName)
  params: {
    assignmentName: guid(sutRgId, runnerPrincipalId, readerRoleId)
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', readerRoleId)
    principalId: runnerPrincipalId
  }
}

module sutRgVmContributorRbac './modules/rg-role-assignment.bicep' = if (sutSafe && hostPoolManagement == 'standard') {
  name: 'avdbm-sut-vmcontrib-${uniqueString(subscription().id, sutResourceGroupName, runnerPrincipalId)}'
  scope: resourceGroup(sutResourceGroupName)
  params: {
    assignmentName: guid(sutRgId, runnerPrincipalId, vmContributorRoleId)
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', vmContributorRoleId)
    principalId: runnerPrincipalId
  }
}

module sutRgDeadlineRbac './modules/rg-role-assignment.bicep' = if (sutSafe && includeChainedFederalAvdTeardown && !deployChainedDeadlineSubScope) {
  name: 'avdbm-sut-deadline-${uniqueString(subscription().id, sutResourceGroupName, runsAutomationPrincipalId)}'
  scope: resourceGroup(sutResourceGroupName)
  params: {
    assignmentName: guid(sutRgId, runsAutomationPrincipalId, deadlineTeardownRole.name)
    roleDefinitionId: deadlineTeardownRole.id
    principalId: runsAutomationPrincipalId
  }
}

resource chainedSubDeadlineRbac 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (deployChainedDeadlineSubScope) {
  name: guid(subscription().id, runsAutomationPrincipalId, deadlineTeardownRole.name, 'chained-sub-deadline')
  properties: {
    roleDefinitionId: deadlineTeardownRole.id
    principalId: runsAutomationPrincipalId
    principalType: 'ServicePrincipal'
  }
}

// RG-scoped Layer 4 stop-only role assignment onto runnerResourceGroupName when supplied upfront.
module runnerRgGuardStopRbac './modules/rg-role-assignment.bicep' = if (runnerRgSafe) {
  name: 'avdbm-guard-stop-rbac-${uniqueString(subscription().id, runnerResourceGroupName, guardAutomationPrincipalId)}'
  scope: resourceGroup(runnerResourceGroupName)
  params: {
    assignmentName: guid(subscriptionResourceId('Microsoft.Resources/resourceGroups', runnerResourceGroupName), guardAutomationPrincipalId, guardStopOnlyRole.name)
    roleDefinitionId: guardStopOnlyRole.id
    principalId: guardAutomationPrincipalId
  }
}

// Chained subscription-scope RBAC: 4-dimension ABAC RBAC Administrator + Contributor (never deployed with empty approvedAssigneePrincipalIds).
resource chainedSubContributorRbac 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (canDeployChainedSubScope) {
  name: guid(subscription().id, runnerPrincipalId, contributorRoleId, 'chained-sub')
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', contributorRoleId)
    principalId: runnerPrincipalId
    principalType: 'ServicePrincipal'
  }
}

resource chainedSubAbacRbacAdmin 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (canDeployChainedSubScope) {
  name: guid(subscription().id, runnerPrincipalId, rbacAdminRoleId, 'chained-sub-abac')
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', rbacAdminRoleId)
    principalId: runnerPrincipalId
    principalType: 'ServicePrincipal'
    conditionVersion: '2.0'
    condition: rbacAbacCondition
  }
}

// Single-subscription guard Deny policy definition (valid ARM PUT/PATCH resource evaluations).
// Protects Automation Accounts against insecure configuration without blocking schedules/jobSchedules arming.
resource singleSubGuardDenyPolicyDef 'Microsoft.Authorization/policyDefinitions@2023-04-01' = if (deploySingleSubGuardPolicy) {
  name: 'avdbm-deny-guard-mutation'
  properties: {
    policyType: 'Custom'
    mode: 'All'
    displayName: 'AVD Benchmark Single-Sub Guard Mutation Deny'
    description: 'Blocks insecure PUT/PATCH mutations on rg-avdbm-guard Automation Accounts, Storage settings, and RBAC assignments while allowing Layer 3/4 schedule arming; DELETE is blocked by CanNotDelete lock.'
    policyRule: {
      if: {
        anyOf: [
          {
            allOf: [
              {
                field: 'type'
                equals: 'Microsoft.Automation/automationAccounts'
              }
              {
                anyOf: [
                  {
                    not: {
                      anyOf: [
                        {
                          field: 'Microsoft.Automation/automationAccounts/publicNetworkAccess'
                          equals: false
                        }
                        {
                          field: 'Microsoft.Automation/automationAccounts/publicNetworkAccess'
                          equals: 'Disabled'
                        }
                      ]
                    }
                  }
                  {
                    field: 'Microsoft.Automation/automationAccounts/disableLocalAuth'
                    notEquals: true
                  }
                ]
              }
            ]
          }
          {
            allOf: [
              {
                field: 'type'
                equals: 'Microsoft.Storage/storageAccounts'
              }
              {
                anyOf: [
                  {
                    field: 'Microsoft.Storage/storageAccounts/allowSharedKeyAccess'
                    notEquals: false
                  }
                  {
                    field: 'Microsoft.Storage/storageAccounts/immutableStorageWithVersioning.enabled'
                    equals: true
                  }
                ]
              }
            ]
          }
          {
            field: 'type'
            equals: 'Microsoft.Storage/storageAccounts/blobServices/containers/immutabilityPolicies'
          }
          {
            field: 'type'
            equals: 'Microsoft.Authorization/roleAssignments'
          }
        ]
      }
      then: {
        effect: 'deny'
      }
    }
  }
}

// Single-pass RG-scoped assignment of singleSubGuardDenyPolicyDef onto guardResourceGroupName (avoids circular dependency with main.bicep).
module singleSubGuardDenyAssignment './modules/rg-policy-assignment.bicep' = if (deploySingleSubGuardPolicy) {
  name: 'avdbm-assign-guard-deny-${uniqueString(subscription().id, guardResourceGroupName)}'
  scope: resourceGroup(guardResourceGroupName)
  params: {
    assignmentName: 'avdbm-deny-guard-mutation'
    policyDefinitionId: singleSubGuardDenyPolicyDef.id
    displayName: 'Deny PUT/PATCH on rg-avdbm-guard Automation, Storage, and RBAC'
  }
}

// Subscription-scoped Deny policy blocking RG-scoped roleAssignment writes outside allowed batch/lab RG prefixes
// and blocking forbidden subscription-scoped privilege escalation (Owner, User Access Admin, unconstrained RBAC Admin).
resource chainedScopeRbacDenyPolicyDef 'Microsoft.Authorization/policyDefinitions@2023-04-01' = if (deploySingleSubGuardPolicy && enableChainedSubscriptionScope) {
  name: 'avdbm-deny-nonlab-rbac-writes'
  properties: {
    policyType: 'Custom'
    mode: 'All'
    displayName: 'AVD Benchmark Deny Role Assignment Writes Outside Allowed Lab RGs'
    description: 'Prevents RG-scoped role assignment writes outside allowed lab RGs and blocks Owner, User Access Admin, or unconstrained RBAC Admin at subscription scope while allowing ABAC-conditioned RBAC Admin.'
    policyRule: {
      if: {
        allOf: [
          {
            field: 'type'
            equals: 'Microsoft.Authorization/roleAssignments'
          }
          {
            anyOf: [
              {
                allOf: [
                  {
                    field: 'id'
                    contains: '/resourceGroups/'
                  }
                  {
                    anyOf: [
                      {
                        field: 'id'
                        like: '*/resourceGroups/${guardResourceGroupName}/providers/Microsoft.Authorization/roleAssignments/*'
                      }
                      {
                        not: {
                          anyOf: [
                            {
                              field: 'id'
                              like: '*/resourceGroups/avd-bm-batch-*/providers/Microsoft.Authorization/roleAssignments/*'
                            }
                            {
                              field: 'id'
                              like: '*/resourceGroups/rg-avd-lab-*/providers/Microsoft.Authorization/roleAssignments/*'
                            }
                            {
                              field: 'id'
                              like: '*/resourceGroups/avdops-*/providers/Microsoft.Authorization/roleAssignments/*'
                            }
                          ]
                        }
                      }
                    ]
                  }
                ]
              }
              {
                allOf: [
                  {
                    field: 'id'
                    notContains: '/resourceGroups/'
                  }
                  {
                    anyOf: [
                      {
                        field: 'Microsoft.Authorization/roleAssignments/roleDefinitionId'
                        like: '*/providers/Microsoft.Authorization/roleDefinitions/${ownerRoleId}'
                      }
                      {
                        field: 'Microsoft.Authorization/roleAssignments/roleDefinitionId'
                        like: '*/providers/Microsoft.Authorization/roleDefinitions/${userAccessAdminRoleId}'
                      }
                      {
                        allOf: [
                          {
                            field: 'Microsoft.Authorization/roleAssignments/roleDefinitionId'
                            like: '*/providers/Microsoft.Authorization/roleDefinitions/${rbacAdminRoleId}'
                          }
                          {
                            field: 'Microsoft.Authorization/roleAssignments/conditionVersion'
                            notEquals: '2.0'
                          }
                        ]
                      }
                    ]
                  }
                ]
              }
            ]
          }
        ]
      }
      then: {
        effect: 'deny'
      }
    }
  }
}

resource chainedScopeRbacDenyAssignment 'Microsoft.Authorization/policyAssignments@2024-04-01' = if (deploySingleSubGuardPolicy && enableChainedSubscriptionScope) {
  name: 'avdbm-deny-nonlab-rbac-writes'
  properties: {
    policyDefinitionId: chainedScopeRbacDenyPolicyDef.id
    displayName: 'Deny role assignment writes outside allowed batch/lab resource groups'
    enforcementMode: 'Default'
  }
}

output deadlineTeardownRoleId string = deadlineTeardownRole.id
output guardStopOnlyRoleId string = guardStopOnlyRole.id
output chainedSubscriptionScopeEnabled bool = canDeployChainedSubScope
output deadlineSubscriptionScopeEnabled bool = deployChainedDeadlineSubScope
output singleSubDenyPolicyDefinitionId string = deploySingleSubGuardPolicy ? singleSubGuardDenyPolicyDef.id : ''
