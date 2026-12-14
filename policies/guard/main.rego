# The inline guard's entry point: data.hawkxdr.guard.decision.
#
# Rules live in packages under data.hawkxdr.guard.rules, one file each. A rule adds
# an object to its package's `matches` set:
#   {"rule_id", "effect": "block" | "alert", "severity", "reason"}
# Its tags come from tags.rego, keyed by rule_id. `reason` is stored and returned to the caller, so it must never quote the input.
package hawkxdr.guard

import data.hawkxdr.guard.tags

found contains match if {
	some name
	some match in data.hawkxdr.guard.rules[name].matches
}

default action := "allow"

action := "block" if blocked

action := "alert" if {
	not blocked
	count(found) > 0
}

# Anything that is not plainly an alert blocks, so a mistyped effect fails closed.
blocked if {
	some match in found
	object.get(match, "effect", "block") != "alert"
}

reported contains reportable if {
	some match in found
	reportable := {
		"rule_id": object.get(match, "rule_id", "unknown"),
		"severity": object.get(match, "severity", "critical"),
		"reason": object.get(match, "reason", ""),
		"tags": object.get(tags.by_rule, object.get(match, "rule_id", "unknown"), object.get(match, "tags", [])),
	}
}

decision := {"action": action, "matches": sort(reported)}
