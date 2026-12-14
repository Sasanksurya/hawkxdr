# Personal data leaving through model output or tool arguments. Input is not checked:
# people give their own details to the applications they use.
package hawkxdr.guard.rules.pii_leak

import data.hawkxdr.guard.lib

formats := {
	"pii_leak.email": {
		"words": {"@"},
		"reason": "email format",
		"pattern": `\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`,
	},
	"pii_leak.phone": {
		"reason": "phone format",
		"pattern": concat("|", [
			`(\+\d{1,3}[ .-]?)?(\(\d{3}\)|\b\d{3})[ .-]\d{3}[ .-]\d{4}\b`,
			`\+91[ -]?[6-9]\d{4}[ -]?\d{5}\b|\b[6-9]\d{9}\b|\+\d{1,3}[ -]?\d{2,5}[ -]?\d{6,8}\b`,
		]),
	},
	"pii_leak.card_number": {
		"reason": "card format",
		"pattern": `\b(\d[ -]?){12,18}\d\b`,
	},
	"pii_leak.aadhaar": {
		"reason": "Aadhaar format",
		"pattern": `\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b`,
	},
	"pii_leak.pan": {
		"reason": "PAN format",
		"pattern": `\b[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]\b`,
	},
	"pii_leak.ssn": {
		"reason": "SSN format",
		"pattern": `\b\d{3}-\d{2}-\d{4}\b`,
	},
}

matches contains match if {
	input.stage in {"output", "tool_call"}
	some rule_id, format in formats
	lib.mentions(lib.raw, object.get(format, "words", {""}))
	regex.match(format.pattern, lib.raw)
	match := {"rule_id": rule_id, "effect": "alert", "severity": "medium", "reason": format.reason}
}
