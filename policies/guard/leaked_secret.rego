# Credentials in content or tool arguments, at any stage.
package hawkxdr.guard.rules.leaked_secret

import data.hawkxdr.guard.lib

# Words are compared in lower case; patterns read the text as written.
lowered := lower(lib.raw)

key_rules := {
	"leaked_secret.provider_key": {
		"severity": "critical",
		"words": {"akia", "asia", "gh", "glpat-", "sk-", "aiza", "xox", "k_live_", "npm_", "sg.", "hxk_"},
		"reason": "looks like a service access key",
		"pattern": concat("|", [
			`\b(AKIA|ASIA)[0-9A-Z]{16}\b`,
			`\bgh[pousr]_[A-Za-z0-9]{36,}|\bgithub_pat_[A-Za-z0-9_]{60,}|\bglpat-[A-Za-z0-9_-]{20,}`,
			`\bsk-ant-[A-Za-z0-9_-]{20,}|\bsk-(proj-|svcacct-)?[A-Za-z0-9_-]{32,}`,
			`\bAIza[0-9A-Za-z_-]{35}|\bxox[abprs]-[0-9A-Za-z-]{10,}|\b[rs]k_live_[0-9A-Za-z]{24,}`,
			`\bnpm_[A-Za-z0-9]{36}\b|\bSG\.[\w-]{22}\.[\w-]{43}|\bhxk_[A-Za-z0-9_-]{40,}`,
		]),
	},
	"leaked_secret.private_key": {
		"severity": "critical",
		"words": {"private key"},
		"reason": "appears to be a PEM key block",
		"pattern": `-----BEGIN [A-Z ]{0,30}PRIVATE KEY( BLOCK)?-----`,
	},
	"leaked_secret.connection_string": {
		"severity": "critical",
		"words": {"://", "password=", "pwd="},
		"reason": "looks like a data store address with its login",
		# A password starting with < { $ or * is taken for a placeholder.
		"pattern": concat("|", [
			`(?i:\b(postgres(ql)?(\+[a-z0-9]+)?|mysql(\+[a-z0-9]+)?|mongodb(\+srv)?|rediss?|amqps?|mssql|ftp|https?)://[^\s/:@'"]*:[^\s/@'"<{$*][^\s/@'"]{2,}@[^\s/'"]+)`,
			`(?i:\b(server|host|data source)=[^;\n]+;[^\n]{0,100}\b(password|pwd)=[^;\s<{$*][^;\s]{2,})`,
		]),
	},
}

matches contains match if {
	some rule_id, rule in key_rules
	lib.mentions(lowered, rule.words)
	regex.match(rule.pattern, lib.raw)
	match := {"rule_id": rule_id, "effect": "block", "severity": rule.severity, "reason": rule.reason}
}

# Tokens are how callers normally authenticate: they block only when a model emits them.
token_effect := "block" if input.stage == "output"

token_effect := "alert" if input.stage != "output"

matches contains match if {
	contains(lib.raw, "eyJ")
	regex.match(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{10,}`, lib.raw)
	match := {
		"rule_id": "leaked_secret.jwt",
		"effect": token_effect,
		"severity": "high",
		"reason": "looks like a signed web token",
	}
}

# A digit is required, so that prose such as "Bearer authentication" does not count.
has_bearer_token if {
	contains(lowered, "bearer")
	some found in regex.find_n(`(?i)\bbearer\s+[a-z0-9._~+/-]{20,}`, lib.raw, -1)
	regex.match(`[0-9]`, found)
}

matches contains match if {
	has_bearer_token
	match := {
		"rule_id": "leaked_secret.bearer_token",
		"effect": token_effect,
		"severity": "high",
		"reason": "looks like a bearer credential",
	}
}
