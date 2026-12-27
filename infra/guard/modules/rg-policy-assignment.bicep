// Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.
// Minimal resource-group-scoped policy assignment helper module for runner-target.bicep.

targetScope = 'resourceGroup'

@description('Name of the policy assignment resource.')
param assignmentName string

@description('Full ARM resource ID of the policy definition to assign.')
param policyDefinitionId string

@description('Display name for the policy assignment.')
param displayName string

resource policyAssignment 'Microsoft.Authorization/policyAssignments@2024-04-01' = {
  name: assignmentName
  properties: {
    policyDefinitionId: policyDefinitionId
    displayName: displayName
    enforcementMode: 'Default'
  }
}
