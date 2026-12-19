package ntu_shower.authz_test

import rego.v1

import data.ntu_shower.authz

subject_with(permissions, scope) := {
	"id": "subject-1",
	"type": "user",
	"roles": ["test-role"],
	"permissions": permissions,
	"device_scope": scope,
}

test_denies_without_permission if {
	doc := {
		"subject": subject_with([], {"all": true, "device_ids": []}),
		"resource": {"type": "device", "device_id": "dev-1"},
		"action": "read",
	}
	not authz.allow with input as doc
}

test_denies_unknown_action if {
	doc := {
		"subject": subject_with(
			[{"resource_type": "device", "action": "read"}],
			{"all": true, "device_ids": []},
		),
		"resource": {"type": "device", "device_id": "dev-1"},
		"action": "write",
	}
	not authz.allow with input as doc
}

test_denies_wrong_resource_type if {
	doc := {
		"subject": subject_with(
			[{"resource_type": "device", "action": "read"}],
			{"all": true, "device_ids": []},
		),
		"resource": {"type": "config", "device_id": "dev-1"},
		"action": "read",
	}
	not authz.allow with input as doc
}

test_allows_global_resource_without_device_scope if {
	doc := {
		"subject": subject_with(
			[{"resource_type": "ota", "action": "read"}],
			{"all": false, "device_ids": []},
		),
		"resource": {"type": "ota"},
		"action": "read",
	}
	authz.allow with input as doc
}

test_allows_device_in_scope if {
	doc := {
		"subject": subject_with(
			[{"resource_type": "device", "action": "photo"}],
			{"all": false, "device_ids": ["dev-1", "dev-2"]},
		),
		"resource": {"type": "device", "device_id": "dev-2"},
		"action": "photo",
	}
	authz.allow with input as doc
}

test_denies_device_outside_scope if {
	doc := {
		"subject": subject_with(
			[{"resource_type": "device", "action": "photo"}],
			{"all": false, "device_ids": ["dev-1"]},
		),
		"resource": {"type": "device", "device_id": "dev-2"},
		"action": "photo",
	}
	not authz.allow with input as doc
}

test_denies_device_without_any_scope if {
	doc := {
		"subject": subject_with(
			[{"resource_type": "device", "action": "read"}],
			{"all": false, "device_ids": []},
		),
		"resource": {"type": "device", "device_id": "dev-1"},
		"action": "read",
	}
	not authz.allow with input as doc
}

test_allows_any_device_when_scope_all if {
	doc := {
		"subject": subject_with(
			[{"resource_type": "session", "action": "write"}],
			{"all": true, "device_ids": []},
		),
		"resource": {"type": "session", "device_id": "dev-any"},
		"action": "write",
	}
	authz.allow with input as doc
}

test_all_devices_requires_scope_all if {
	doc := {
		"subject": subject_with(
			[{"resource_type": "device", "action": "read"}],
			{"all": false, "device_ids": ["dev-1"]},
		),
		"resource": {"type": "device", "all_devices": true},
		"action": "read",
	}
	not authz.allow with input as doc
}

test_all_devices_allowed_when_scope_all if {
	doc := {
		"subject": subject_with(
			[{"resource_type": "device", "action": "read"}],
			{"all": true, "device_ids": []},
		),
		"resource": {"type": "device", "all_devices": true},
		"action": "read",
	}
	authz.allow with input as doc
}

test_access_permission_is_not_device_scoped if {
	doc := {
		"subject": subject_with(
			[{"resource_type": "access", "action": "write"}],
			{"all": false, "device_ids": []},
		),
		"resource": {"type": "access"},
		"action": "write",
	}
	authz.allow with input as doc
}
