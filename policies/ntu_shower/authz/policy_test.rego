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
		"subject": subject_with([], {"all_devices": true, "device_ids": []}),
		"resource": {"type": "device", "scope": "device", "device_id": "dev-1"},
		"action": "read",
	}
	not authz.allow with input as doc
}

test_denies_unknown_action if {
	doc := {
		"subject": subject_with(
			[{"resource_type": "device", "action": "read"}],
			{"all_devices": true, "device_ids": []},
		),
		"resource": {"type": "device", "scope": "device", "device_id": "dev-1"},
		"action": "write",
	}
	not authz.allow with input as doc
}

test_denies_wrong_resource_type if {
	doc := {
		"subject": subject_with(
			[{"resource_type": "device", "action": "read"}],
			{"all_devices": true, "device_ids": []},
		),
		"resource": {"type": "config", "scope": "device", "device_id": "dev-1"},
		"action": "read",
	}
	not authz.allow with input as doc
}

test_allows_global_resource_without_device_scope if {
	doc := {
		"subject": subject_with(
			[{"resource_type": "ota", "action": "read"}],
			{"all_devices": false, "device_ids": []},
		),
		"resource": {"type": "ota", "scope": "global"},
		"action": "read",
	}
	authz.allow with input as doc
}

test_allows_device_in_scope if {
	doc := {
		"subject": subject_with(
			[{"resource_type": "device", "action": "photo"}],
			{"all_devices": false, "device_ids": ["dev-1", "dev-2"]},
		),
		"resource": {"type": "device", "scope": "device", "device_id": "dev-2"},
		"action": "photo",
	}
	authz.allow with input as doc
}

test_denies_device_outside_scope if {
	doc := {
		"subject": subject_with(
			[{"resource_type": "device", "action": "photo"}],
			{"all_devices": false, "device_ids": ["dev-1"]},
		),
		"resource": {"type": "device", "scope": "device", "device_id": "dev-2"},
		"action": "photo",
	}
	not authz.allow with input as doc
}

test_denies_device_without_any_scope if {
	doc := {
		"subject": subject_with(
			[{"resource_type": "device", "action": "read"}],
			{"all_devices": false, "device_ids": []},
		),
		"resource": {"type": "device", "scope": "device", "device_id": "dev-1"},
		"action": "read",
	}
	not authz.allow with input as doc
}

test_allows_any_device_when_all_devices if {
	doc := {
		"subject": subject_with(
			[{"resource_type": "session", "action": "write"}],
			{"all_devices": true, "device_ids": []},
		),
		"resource": {"type": "session", "scope": "device", "device_id": "dev-any"},
		"action": "write",
	}
	authz.allow with input as doc
}

test_fleet_requires_all_devices_scope if {
	doc := {
		"subject": subject_with(
			[{"resource_type": "device", "action": "read"}],
			{"all_devices": false, "device_ids": ["dev-1"]},
		),
		"resource": {"type": "device", "scope": "fleet"},
		"action": "read",
	}
	not authz.allow with input as doc
}

test_fleet_allowed_when_all_devices_scope if {
	doc := {
		"subject": subject_with(
			[{"resource_type": "device", "action": "read"}],
			{"all_devices": true, "device_ids": []},
		),
		"resource": {"type": "device", "scope": "fleet"},
		"action": "read",
	}
	authz.allow with input as doc
}

test_denies_missing_resource_scope_even_with_permission if {
	doc := {
		"subject": subject_with(
			[{"resource_type": "device", "action": "read"}],
			{"all_devices": true, "device_ids": []},
		),
		"resource": {"type": "device", "device_id": "dev-1"},
		"action": "read",
	}
	not authz.allow with input as doc
}

test_denies_invalid_resource_scope if {
	doc := {
		"subject": subject_with(
			[{"resource_type": "device", "action": "read"}],
			{"all_devices": true, "device_ids": []},
		),
		"resource": {"type": "device", "scope": "tenant", "device_id": "dev-1"},
		"action": "read",
	}
	not authz.allow with input as doc
}

test_denies_device_scope_without_device_id_even_if_all_devices if {
	doc := {
		"subject": subject_with(
			[{"resource_type": "device", "action": "read"}],
			{"all_devices": true, "device_ids": []},
		),
		"resource": {"type": "device", "scope": "device"},
		"action": "read",
	}
	not authz.allow with input as doc
}

test_denies_legacy_all_field_as_scope_source if {
	doc := {
		"subject": subject_with(
			[{"resource_type": "device", "action": "read"}],
			{"all": true, "device_ids": []},
		),
		"resource": {"type": "device", "scope": "fleet"},
		"action": "read",
	}
	not authz.allow with input as doc
}

test_access_permission_is_not_device_scoped if {
	doc := {
		"subject": subject_with(
			[{"resource_type": "access", "action": "write"}],
			{"all_devices": false, "device_ids": []},
		),
		"resource": {"type": "access", "scope": "global"},
		"action": "write",
	}
	authz.allow with input as doc
}
