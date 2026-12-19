package ntu_shower.authz

import rego.v1

default allow := false

allow if {
	some permission in input.subject.permissions
	permission.resource_type == input.resource.type
	permission.action == input.action
	resource_scope_allows
}

resource_scope_allows if {
	input.resource.scope == "global"
}

resource_scope_allows if {
	input.resource.scope == "fleet"
	input.subject.device_scope.all_devices
}

resource_scope_allows if {
	input.resource.scope == "device"
	input.resource.device_id != ""
	device_in_scope
}

device_in_scope if input.subject.device_scope.all_devices

device_in_scope if {
	some device_id in input.subject.device_scope.device_ids
	device_id == input.resource.device_id
}
