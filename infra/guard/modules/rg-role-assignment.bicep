// Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.
// Minimal resource-group-scoped role assignment helper module for runner-target.bicep.

targetScope = 'resourceGroup'

@description('Deterministic GUID name for the role assignment.')
param assignmentName string

@description('Full ARM resource ID of the role definition to assign.')
param roleDefinitionId string

@description('Entra object ID (principal ID) receiving the role assignment.')
param principalId string

@description('Principal type for the role assignment.')
param principalType string = 'ServicePrincipal'

resource roleAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: assignmentName
  properties: {
    roleDefinitionId: roleDefinitionId
    principalId: principalId
    principalType: principalType
  }
}
