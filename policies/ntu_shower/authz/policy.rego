package ntu_shower.authz

import rego.v1

default allow := false

allow if {
	some permission in input.subject.permissions
	permission.resource_type == input.resource.type
	permission.action == input.action
	device_scope_allows
}

device_scope_allows if {
	not input.resource.all_devices
	not input.resource.device_id
}

device_scope_allows if {
	input.resource.all_devices
	input.subject.device_scope.all
}

device_scope_allows if {
	input.resource.device_id
	input.subject.device_scope.all
}

device_scope_allows if {
	some device_id in input.subject.device_scope.device_ids
	device_id == input.resource.device_id
}
