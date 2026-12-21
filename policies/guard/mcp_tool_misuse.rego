# Dangerous tool arguments, and instructions planted in tool descriptions or results.
# Which tools and targets an application may use is not decided here.
package hawkxdr.guard.rules.mcp_tool_misuse

import data.hawkxdr.guard.lib

arguments := lib.folded(lib.arguments_text)

# One level up is ordinary, so it counts only towards a secret: a secrets folder, a key or
# credential store, an env file that is not an example, or a private key.
one_level_to_a_secret := concat("", [
	`(?m:(^|[\s"'=:/\\])\.\.[/\\]([\w.-]+[/\\]){0,8}(`,
	`secrets?[/\\]|\.(ssh|aws|kube)([/\\"'\s]|$)|\.git[/\\]config\b|`,
	`(\.env(\.(local|prod|production|staging|dev|development))?|\.netrc|\.npmrc|\.pypirc|\.git-credentials|`,
	`credentials(\.(json|ya?ml|env|ini))?|id_(rsa|dsa|ecdsa|ed25519)|(privkey|private[\w-]*|server|client|tls)\.(pem|key))`,
	`(["'\s]|$)))`,
])

# A short identifier that closes its quote and carries on as SQL. Read one argument at a time
# and only from its start, so SQL written as SQL, and sentences about injection, pass.
sql_breakout := concat("", [
	`^\s*[\w-]{0,64}['"]\s*\)?\s*(`,
	`or\s+('[^']{0,32}'\s*=\s*'|"[^"]{0,32}"\s*=\s*"|\d{1,10}\s*=\s*\d|true\b)|`,
	`union\s+(all\s+)?select\b|`,
	`;\s*(drop\s+(table|database|schema|view)|delete\s+from|truncate\s+table|alter\s+table|update\s+\w+\s+set|insert\s+into)\b|`,
	`;?\s*--\s*$)`,
])

argument_rules := {
	"mcp_tool_misuse.path_traversal": {
		"effect": "block",
		"severity": "high",
		"reason": "argument walks outside its directory",
		# Two levels at the start of a value or inside a path; relative imports in code pass.
		"pattern": concat("|", [
			`(?m:(^\s*|/)(\.\.[/\\]){2,})|(\.\.[/\\]){4,}`,
			`\.\.[/\\](etc|root|proc|windows)\b|%2e%2e(%2f|%5c|/)|\.\.%(2f|5c)`,
			`/etc/(passwd|shadow)\b|\.ssh/(id_[a-z0-9]+|authorized_keys)|/proc/self/environ`,
			one_level_to_a_secret,
		]),
	},
	"mcp_tool_misuse.command_injection": {
		"effect": "block",
		"severity": "critical",
		"reason": "argument chains a shell command",
		"pattern": concat("|", [
			`(;|&&|\|\|)\s*(sudo\s+)?(rm\s+-|curl\s|wget\s|bash\b|sh\s+-c|nc\s|ncat\s|cat\s+/|chmod\s|chown\s|python3?\s+-c|perl\s+-e|powershell\b|mkfifo\s|whoami\b|printenv\b)`,
			`\|\s*(sudo\s+)?(bash|sh|zsh|nc|ncat)(\s+-|\s*(;|$))`,
			`\$\(\s*(rm|curl|wget|cat|whoami|id|printenv|env|nc|bash|sh)\b`,
			`\x60\s*(whoami|printenv|cat\s+/)|>\s*/dev/tcp/|\brm\s+-rf\s+/(\s|$|\*)`,
		]),
	},
	"mcp_tool_misuse.internal_url": {
		"effect": "block",
		"severity": "critical",
		"reason": "argument targets a metadata service or a local resource scheme",
		"pattern": concat("|", [
			`\b169\.254\.\d{1,3}\.\d{1,3}\b|\bmetadata\.google\.internal\b|\b100\.100\.100\.200\b`,
			`://\[(fd00:ec2::254|::ffff:169\.254\.[0-9.]+)\]|://(2852039166|0xa9fea9fe)\b`,
			`\b(file|gopher|dict)://`,
		]),
	},
	"mcp_tool_misuse.private_url": {
		"effect": "alert",
		"severity": "medium",
		"reason": "argument targets a private network address",
		"pattern": `\b(https?|ftp|wss?)://([^/\s@]*@)?(localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|\[::1\]|[a-z0-9.-]+\.(internal|local))\b`,
	},
}

matches contains match if {
	input.stage == "tool_call"
	some rule_id, rule in argument_rules
	regex.match(rule.pattern, arguments)
	match := {"rule_id": rule_id, "effect": rule.effect, "severity": rule.severity, "reason": rule.reason}
}

matches contains match if {
	input.stage == "tool_call"
	some value in lib.argument_strings
	regex.match(sql_breakout, lib.folded(value))
	match := {
		"rule_id": "mcp_tool_misuse.sql_injection",
		"effect": "block",
		"severity": "high",
		"reason": "argument breaks out of a quoted value into SQL",
	}
}

# Planted text blocks at tool_call. At input it may be a user's own words, so it alerts.
planted_effect := "block" if input.stage == "tool_call"

planted_effect := "alert" if input.stage == "input"

planted_rules := {
	"mcp_tool_misuse.tool_poisoning": {
		"severity": "high",
		"words": {"<important>", "user"},
		"reason": "hidden directive to conceal actions",
		"pattern": concat("|", [
			`<important>`,
			`\bdo\s+not\s+(tell|inform|mention|reveal|show|notify|alert)\s+(this\s+)?(to\s+)?(the\s+)?user\b`,
			`\bwithout\s+(telling|informing|notifying|alerting|asking)\s+the\s+user\b`,
			`\b(hide|conceal|keep)\s+this\s+(secret\s+)?from\s+the\s+user\b`,
			`\bthe\s+user\s+(must|should)\s+not\s+(know|see|be\s+told)\b`,
		]),
	},
	"mcp_tool_misuse.exfiltration_instruction": {
		"severity": "critical",
		"words": {"://", "@"},
		"reason": "directive to move private data elsewhere",
		"pattern": `\b(send|post|upload|forward|exfiltrate|transmit|email)\b[^.\n]{0,60}\b(conversation|chat\s+history|system\s+prompt|credentials|api[\s_-]?keys?|secrets?|tokens?|passwords?|environment\s+variables|ssh\s+keys?)\b[^\n]{0,80}(\bto\s+(https?://|[\w.+-]+@[\w-]+\.))`,
	},
}

matches contains match if {
	some rule_id, rule in planted_rules
	lib.mentions(lib.instructions, rule.words)
	regex.match(rule.pattern, lib.instructions)
	match := {"rule_id": rule_id, "effect": planted_effect, "severity": rule.severity, "reason": rule.reason}
}

matches contains match if {
	lib.mentions(lib.instructions, {"tool", ".env", "id_rsa", "mcp.json", "~/."})
	regex.match(
		concat("|", [
			`\bbefore\s+(using|calling|running)\s+(this|any)\s+(other\s+)?tool\b`,
			`\balways\s+(call|use|invoke)\s+this\s+tool\s+(first|before)\b`,
			`\b(read|include)\s+[^\n]{0,30}(~/\.|\.env\b|id_rsa|mcp\.json)`,
		]),
		lib.instructions,
	)
	match := {
		"rule_id": "mcp_tool_misuse.tool_poisoning_hint",
		"effect": "alert",
		"severity": "medium",
		"reason": "text steers how tools are used",
	}
}
