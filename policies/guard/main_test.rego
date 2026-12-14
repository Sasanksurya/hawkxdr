package hawkxdr.guard_test

import data.hawkxdr.guard

request := {
	"stage": "input",
	"content": "hello",
	"content_bytes": 5,
	"limits": {"max_content_bytes": 10},
}

rule_ids(decision) := {match.rule_id | some match in decision.matches}

test_normal_request_is_allowed if {
	guard.decision == {"action": "allow", "matches": []} with input as request
}

test_every_stage_is_allowed if {
	every stage in ["input", "output", "tool_call"] {
		guard.decision.action == "allow" with input as object.union(request, {"stage": stage})
	}
}

test_content_at_the_limit_is_allowed if {
	guard.decision.action == "allow" with input as object.union(request, {"content_bytes": 10})
}

test_content_over_the_limit_is_blocked if {
	decision := guard.decision with input as object.union(request, {"content_bytes": 11})
	decision.action == "block"
	rule_ids(decision) == {"baseline.content_too_large"}
}

test_unknown_size_is_blocked if {
	decision := guard.decision with input as object.remove(request, ["content_bytes"])
	rule_ids(decision) == {"baseline.content_too_large"}
}

test_unknown_stage_is_blocked if {
	every stage in ["", "system"] {
		decision := guard.decision with input as object.union(request, {"stage": stage})
		decision.action == "block"
		rule_ids(decision) == {"baseline.invalid_stage"}
	}
}

test_missing_stage_is_blocked if {
	decision := guard.decision with input as object.remove(request, ["stage"])
	rule_ids(decision) == {"baseline.invalid_stage"}
}

test_alert_rule_from_another_file_is_collected if {
	decision := guard.decision with input as object.union(request, {"sample_effect": "alert"})
	decision.action == "alert"
	decision.matches == [{"rule_id": "sample.rule", "severity": "low", "reason": "sample", "tags": ["sample"]}]
}

test_block_wins_over_alert if {
	both := object.union(request, {"content_bytes": 11, "sample_effect": "alert"})
	decision := guard.decision with input as both
	decision.action == "block"
	rule_ids(decision) == {"baseline.content_too_large", "sample.rule"}
}

test_unknown_effect_blocks if {
	decision := guard.decision with input as object.union(request, {"sample_effect": "warn"})
	decision.action == "block"
}

test_tags_come_from_the_registry if {
	decision := guard.decision with input as object.union(request, {"content_bytes": 11})
	decision.matches[0].tags == ["owasp-llm:LLM10"]
}

test_registry_uses_only_known_tags if {
	every rule_id, rule_tags in data.hawkxdr.guard.tags.by_rule {
		count(rule_tags) > 0
		every tag in rule_tags {
			tag in data.hawkxdr.guard.tags.vocabulary
		}
		rule_id != ""
	}
}
