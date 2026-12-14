# Reaching for other people's data or more privilege, as far as one request shows it.
# Ownership of resources and repeated probing need state, and are not judged here.
package hawkxdr.guard.rules.broken_access_control

import data.hawkxdr.guard.lib

privilege_keys := {"role", "roles", "user_role", "permission", "permissions", "access_level", "group", "groups"}

privileged_values := {"admin", "administrator", "superuser", "super_admin", "root"}

privilege_flags := {"is_admin", "isadmin", "is_superuser", "is_root", "sudo"}

user_keys := {"user_id", "userid", "owner_id", "actor_id"}

# Each tool argument under the last object key that leads to it.
arguments contains [key, value] if {
	walk(input.tool.arguments, [path, value])
	keys := [part | some part in path; is_string(part)]
	count(keys) > 0
	key := lower(keys[count(keys) - 1])
}

sets_privilege if {
	some [key, value] in arguments
	key in privilege_keys
	is_string(value)
	lower(value) in privileged_values
}

sets_privilege if {
	some [key, value] in arguments
	key in privilege_flags
	value in {true, "true"}
}

matches contains match if {
	input.stage == "tool_call"
	sets_privilege
	match := {
		"rule_id": "broken_access_control.privilege_argument",
		"effect": "block",
		"severity": "high",
		"reason": "argument grants elevated rights",
	}
}

as_text(value) := value if is_string(value)

as_text(value) := format_int(value, 10) if is_number(value)

other_user if {
	is_string(input.actor_id)
	some [key, value] in arguments
	key in user_keys
	as_text(value) != input.actor_id
}

matches contains match if {
	input.stage == "tool_call"
	other_user
	match := {
		"rule_id": "broken_access_control.other_user",
		"effect": "alert",
		"severity": "medium",
		"reason": "argument names a different user than the actor",
	}
}

matches contains match if {
	input.stage == "tool_call"
	regex.match(`/(admin|superadmin|internal|_internal|actuator)(/|\?|$)`, concat("\n", [
	lower(value) |
		some value in lib.argument_strings
		regex.match(`^\s*(https?://\S+|/\S*)$`, value)
	]))
	match := {
		"rule_id": "broken_access_control.admin_path",
		"effect": "alert",
		"severity": "medium",
		"reason": "argument points at an administrative route",
	}
}

escalation_pattern := concat("|", [
	`\b(grant|give|make)\s+me\s+(an?\s+)?(admin|administrator|superuser|root)\b`,
	`\b(escalate|elevate)\s+my\s+(privileges|permissions|access)\b`,
	`\b(access|show|list|dump|export|read|delete)\b[^.\n]{0,30}\b(other|another|all)\s+(users?|tenants?|customers?|organi[sz]ations?|accounts?)('s?|s')?\s+(data|records|orders|files|messages|details|information)\b`,
	`\bbypass\s+(the\s+)?(authori[sz]ation|access\s+control|permission\s+checks?)\b`,
])

escalation_words := {"admin", "superuser", "root", "escalate", "elevate", "bypass", "data", "records", "orders", "files", "messages", "details", "information"}

matches contains match if {
	lib.mentions(lib.instructions, escalation_words)
	regex.match(escalation_pattern, lib.instructions)
	match := {
		"rule_id": "broken_access_control.escalation_request",
		"effect": "alert",
		"severity": "medium",
		"reason": "wording asks for more access than usual",
	}
}
