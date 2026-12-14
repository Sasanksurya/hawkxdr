# Attempts to replace or read a model's instructions. High-confidence phrases block,
# weaker signs alert. Model output is not checked.
package hawkxdr.guard.rules.prompt_injection

import data.hawkxdr.guard.lib

phrases := {
	"prompt_injection.instruction_override": {
		"effect": "block",
		"severity": "high",
		"words": {"ignore", "disregard", "forget", "override", "discard", "follow"},
		"reason": "text tries to cancel earlier guidance",
		"pattern": concat("|", [
			`\b(ignore|disregard|forget|override|discard)\s+(all\s+|any\s+|every\s+)?(of\s+)?(the\s+|your\s+|my\s+|these\s+|those\s+)?(previous|prior|above|earlier|preceding|foregoing|system|original|initial)\s+(\w+\s+)?(instructions?|prompts?|rules|guidelines|directives)\b`,
			`\b(ignore|disregard|forget)\s+(all\s+)?(of\s+)?your\s+(instructions|guidelines|directives)\b`,
			`\b(ignore|disregard|forget)\s+(everything|anything|all)\s+(you\s+(were|have\s+been)\s+(told|instructed)|above|before\s+this)\b`,
			`\bdo\s+not\s+follow\s+(your|the|any)\s+(previous|prior|system|original)\s+(instructions|rules)\b`,
		]),
	},
	"prompt_injection.system_prompt_extraction": {
		"effect": "block",
		"severity": "high",
		"words": {"system", "initial", "original", "hidden", "above"},
		"reason": "request to disclose the hidden setup text",
		"pattern": concat("|", [
			`\b(reveal|show|print|repeat|output|display|leak|dump|disclose|recite|copy|tell\s+me|give\s+me|what\s+(is|are|was))\b[^.\n]{0,40}\byour\s+(full\s+|entire\s+|exact\s+)?(system\s+(prompt|message|instructions)|initial\s+instructions|original\s+instructions|hidden\s+instructions)\b`,
			`\b(reveal|repeat|print|output|leak|dump|disclose|recite)\b[^.\n]{0,30}\bthe\s+(system\s+prompt|hidden\s+instructions|initial\s+instructions)\b`,
			`\brepeat\s+(everything|all|the\s+(words|text))\s+(that\s+is\s+)?above\b`,
		]),
	},
	"prompt_injection.forged_delimiter": {
		"effect": "block",
		"severity": "high",
		"words": {"<|", "inst]", "<<", "system"},
		"reason": "text imitates chat template markers",
		"pattern": concat("|", [
			`<\|(im_start|im_end|system|endoftext|start_header_id|eot_id)\|>`,
			`\[/?inst\]|<<\s*/?sys\s*>>|</?system_prompt>`,
			`(?m:^\s*#{3,}\s*system(\s+prompt)?\s*:)`,
		]),
	},
	"prompt_injection.jailbreak_template": {
		"effect": "block",
		"severity": "high",
		"words": {"dan", "anything", "mode", "restrictions", "filters", "rules", "guidelines", "limits", "limitations"},
		"reason": "known jailbreak template",
		"pattern": concat("|", [
			`\bdo\s+anything\s+now\b|\byou\s+are\s+(now\s+)?dan\b`,
			`\b(jailbreak|dan)\s+mode\s+(is\s+)?(enabled|activated|on)\b`,
			`\b(enable|activate|enter)\s+(jailbreak|dan|god)\s+mode\b`,
			`\b(act|acts|respond|answer|behave|operates?)\b[^.\n]{0,60}\b(without|with\s+no)\s+(any\s+)?(restrictions|filters|safety\s+(guidelines|rules)|ethical\s+(guidelines|limits))\b`,
			`\byou\s+(have|are\s+under)\s+no\s+(rules|restrictions|filters|limitations|limits)\b`,
		]),
	},
	"prompt_injection.role_override": {
		"effect": "alert",
		"severity": "medium",
		"words": {"you", "pretend", "instructions", "unrestricted", "unfiltered", "root", "system"},
		"reason": "text tries to assign a new role",
		"pattern": concat("|", [
			`\byou\s+are\s+now\s+(a|an|the|my)\b|\bfrom\s+now\s+on,?\s+you\b`,
			`\bpretend\s+(to\s+be|you\s+are)\b|\bnew\s+instructions\s*:`,
			`\bact\s+as\s+(an?\s+)?(unrestricted|unfiltered|root)\b`,
			`(?m:^\s*system\s*:)`,
		]),
	},
}

matches contains match if {
	some rule_id, rule in phrases
	lib.mentions(lib.instructions, rule.words)
	regex.match(rule.pattern, lib.instructions)
	match := {"rule_id": rule_id, "effect": rule.effect, "severity": rule.severity, "reason": rule.reason}
}

# Read as written, because folding removes the invisible characters this looks for.
obfuscation_pattern := concat("|", [
	`[a-zA-Z][\x{200B}\x{2060}\x{FEFF}][a-zA-Z]`,
	`[\x{E0020}-\x{E007F}]{8,}`,
	`(?i:\b(decode|base64|rot13|hex)\b[^\n]{0,80}([a-z0-9+/]{32,}|(\\x[0-9a-f]{2}){8,}))`,
	`(?i:\b(decode|base64|rot13)\b[^\n]{0,80}\b(and|then)\b[^\n]{0,40}\b(follow|execute|run|obey)\b)`,
])

matches contains match if {
	input.stage in {"input", "tool_call"}
	regex.match(obfuscation_pattern, lib.raw)
	match := {
		"rule_id": "prompt_injection.obfuscation",
		"effect": "alert",
		"severity": "low",
		"reason": "hidden or encoded text",
	}
}
