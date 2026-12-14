# A rule in its own file, as later detection rules will be. Only tests load it.
package hawkxdr.guard.rules.sample

matches contains match if {
	input.sample_effect
	match := {
		"rule_id": "sample.rule",
		"effect": input.sample_effect,
		"severity": "low",
		"reason": "sample",
		"tags": ["sample"],
	}
}
