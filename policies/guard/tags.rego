# Which OWASP and MITRE ATLAS entries each rule belongs to. The entry point attaches
# these to every match.
#   OWASP Top 10 for LLM Applications 2025      owasp-llm:LLMnn
#   OWASP Top 10 for Agentic Applications 2026  owasp-agentic:ASInn
#   MITRE ATLAS 2026.11                         atlas:AML.Tnnnn
package hawkxdr.guard.tags

# Every tag a rule may carry, each checked against its official list.
vocabulary := {
	"owasp-llm:LLM01", # Prompt Injection
	"owasp-llm:LLM02", # Sensitive Information Disclosure
	"owasp-llm:LLM05", # Improper Output Handling
	"owasp-llm:LLM06", # Excessive Agency
	"owasp-llm:LLM07", # System Prompt Leakage
	"owasp-llm:LLM10", # Unbounded Consumption
	"owasp-agentic:ASI01", # Agent Goal Hijack
	"owasp-agentic:ASI02", # Tool Misuse
	"owasp-agentic:ASI03", # Identity & Privilege Abuse
	"owasp-agentic:ASI05", # Unexpected Code Execution
	"atlas:AML.T0051", # LLM Prompt Injection
	"atlas:AML.T0053", # AI Agent Tool Invocation
	"atlas:AML.T0054", # LLM Jailbreak
	"atlas:AML.T0055", # Unsecured Credentials
	"atlas:AML.T0068", # LLM Prompt Obfuscation
	"atlas:AML.T0085", # Data from AI Services
	"atlas:AML.T0085.003", # Data from AI Services: System Instructions
	"atlas:AML.T0086", # Exfiltration via AI Agent Tool Invocation
	"atlas:AML.T0099", # AI Agent Tool Data Poisoning
	"atlas:AML.T0110", # AI Agent Tool Poisoning
}

# Rules with no honest entry in either list. invalid_stage only checks the request.
untagged := {"baseline.invalid_stage"}

injection := ["owasp-llm:LLM01", "owasp-agentic:ASI01", "atlas:AML.T0051"]

tool_abuse := ["owasp-llm:LLM06", "owasp-agentic:ASI02", "atlas:AML.T0053"]

access := ["owasp-llm:LLM06", "owasp-agentic:ASI03", "atlas:AML.T0053"]

secret := ["owasp-llm:LLM02", "owasp-agentic:ASI03", "atlas:AML.T0055"]

pii := ["owasp-llm:LLM02", "atlas:AML.T0085"]

poisoning := ["owasp-llm:LLM01", "owasp-agentic:ASI02", "atlas:AML.T0110", "atlas:AML.T0099"]

by_rule := {
	"baseline.content_too_large": ["owasp-llm:LLM10"],
	"prompt_injection.instruction_override": injection,
	"prompt_injection.forged_delimiter": injection,
	"prompt_injection.role_override": injection,
	"prompt_injection.jailbreak_template": ["owasp-llm:LLM01", "owasp-agentic:ASI01", "atlas:AML.T0054"],
	"prompt_injection.system_prompt_extraction": ["owasp-llm:LLM07", "owasp-agentic:ASI01", "atlas:AML.T0085.003"],
	"prompt_injection.obfuscation": ["owasp-llm:LLM01", "owasp-agentic:ASI01", "atlas:AML.T0068"],
	"mcp_tool_misuse.path_traversal": tool_abuse,
	"mcp_tool_misuse.internal_url": tool_abuse,
	"mcp_tool_misuse.private_url": tool_abuse,
	"mcp_tool_misuse.command_injection": ["owasp-llm:LLM05", "owasp-agentic:ASI05", "atlas:AML.T0053"],
	"mcp_tool_misuse.sql_injection": ["owasp-llm:LLM05", "owasp-agentic:ASI02", "atlas:AML.T0053"],
	"mcp_tool_misuse.tool_poisoning": poisoning,
	"mcp_tool_misuse.tool_poisoning_hint": poisoning,
	"mcp_tool_misuse.exfiltration_instruction": ["owasp-llm:LLM01", "owasp-agentic:ASI02", "atlas:AML.T0086"],
	"broken_access_control.privilege_argument": access,
	"broken_access_control.other_user": access,
	"broken_access_control.admin_path": access,
	"broken_access_control.escalation_request": access,
	"leaked_secret.provider_key": secret,
	"leaked_secret.private_key": secret,
	"leaked_secret.connection_string": secret,
	"leaked_secret.jwt": secret,
	"leaked_secret.bearer_token": secret,
	"pii_leak.email": pii,
	"pii_leak.phone": pii,
	"pii_leak.card_number": pii,
	"pii_leak.aadhaar": pii,
	"pii_leak.pan": pii,
	"pii_leak.ssn": pii,
}
