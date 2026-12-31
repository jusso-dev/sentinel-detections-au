extension MicrosoftSecurity

// Select a pilot by adding its stable detection ID in the deployment repository.
var enabledIds = []
var rules = [
  loadJsonContent('../../detections/defender-xdr/soc_endpoint_clickfix_paste.json')
  loadJsonContent('../../detections/defender-xdr/ai_attack_clickfix_opencode_lure.json')
  loadJsonContent('../../detections/defender-xdr/ai_attack_clickfix_opencode_extension_sideload.json')
  loadJsonContent('../../detections/defender-xdr/ai_attack_clickfix_opencode_agent_and_network.json')
  loadJsonContent('../../detections/defender-xdr/ai_attack_clickfix_opencode_task_persistence.json')
  loadJsonContent('../../detections/defender-xdr/soc_endpoint_remote_access_tool.json')
  loadJsonContent('../../detections/defender-xdr/soc_endpoint_mass_service_stop.json')
  loadJsonContent('../../detections/defender-xdr/soc_endpoint_security_service_stopped.json')
  loadJsonContent('../../detections/defender-xdr/soc_endpoint_recovery_disabled.json')
  loadJsonContent('../../detections/defender-xdr/lotl_vssadmin_shadow_delete.json')
  loadJsonContent('../../detections/defender-xdr/soc_endpoint_ransomware_mass_rename.json')
  loadJsonContent('../../detections/defender-xdr/soc_endpoint_ransom_note.json')
  loadJsonContent('../../detections/defender-xdr/soc_email_teams_external_helpdesk.json')
  loadJsonContent('../../detections/defender-xdr/soc_email_teams_external_then_remote_tool.json')
]

resource detection 'Microsoft.Security/detectionRules@2026-06-01-preview' = [for rule in rules: {
  id: rule.id
  displayName: rule.displayName
  status: contains(enabledIds, rule.id) ? 'enabled' : 'disabled'
  schedule: rule.schedule
  queryCondition: rule.queryCondition
  detectionAction: {
    alertTemplate: union(rule.detectionAction.alertTemplate, {
      entityMappings: toObject(items(rule.detectionAction.alertTemplate.entityMappings),
        group => group.key,
        group => map(group.value, (mapping, i) => union(mapping, { id: '${group.key}${i}' })))
    })
  }
}]
