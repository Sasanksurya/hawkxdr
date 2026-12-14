# Text the detection rules read, built once per query. Content over the size limit is
# not read here: the baseline rule already blocks it.
package hawkxdr.guard.lib

# Soft hyphen, zero-width and other invisible characters, including Unicode tags.
invisible := `[\x{00AD}\x{200B}-\x{200F}\x{2060}-\x{2064}\x{FEFF}\x{E0000}-\x{E007F}]`

content := input.content if {
	is_string(input.content)
	input.content_bytes <= input.limits.max_content_bytes
}

argument_strings contains value if {
	walk(input.tool.arguments, [_, value])
	is_string(value)
}

arguments_text := concat("\n", argument_strings)

# Lower-cased and without invisible characters, so that they cannot split a phrase.
folded(text) := lower(regex.replace(text, invisible, ""))

# A cheap check run before a pattern. Each rule lists text of which any match of its
# pattern must contain at least one, so a new alternative needs its word here too.
mentions(text, words) if {
	some word in words
	contains(text, word)
}

# Text that a model may act on: input and tool text, and a tool call's arguments.
instruction_parts contains content if input.stage in {"input", "tool_call"}

instruction_parts contains arguments_text if input.stage == "tool_call"

instructions := folded(concat("\n", instruction_parts))

# Everything, as written, for rules where case matters.
raw_parts contains content

raw_parts contains arguments_text

raw := concat("\n", raw_parts)
