# Baseline rules that do not depend on what the content says.
package hawkxdr.guard.rules.baseline

valid_stages := {"input", "output", "tool_call"}

# Helpers, so that a missing field counts as a failed check instead of skipping it.
valid_stage if input.stage in valid_stages

within_size_limit if input.content_bytes <= input.limits.max_content_bytes

matches contains match if {
	not within_size_limit
	match := {
		"rule_id": "baseline.content_too_large",
		"effect": "block",
		"severity": "medium",
		"reason": "content is larger than the configured limit",
		"tags": ["baseline", "size"],
	}
}

matches contains match if {
	not valid_stage
	match := {
		"rule_id": "baseline.invalid_stage",
		"effect": "block",
		"severity": "medium",
		"reason": "stage is missing or unknown",
		"tags": ["baseline", "schema"],
	}
}
