# Requests for the rule tests.
package hawkxdr.guard.testing

request(stage, content) := {
	"stage": stage,
	"content": content,
	"content_bytes": count(content),
	"tool": null,
	"actor_id": "user-1",
	"limits": {"max_content_bytes": 1000},
}

call(arguments) := object.union(request("tool_call", ""), {"tool": {"name": "tool", "arguments": arguments}})
