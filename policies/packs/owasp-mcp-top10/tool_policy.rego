package warden.tool_policy

# Tool-call policy: allow / deny / require_approval based on tool name and
# caller approval state. Unknown tools -> deny (fail closed).
default decision := "deny"

decision := "allow" {
    input.tool == "get_weather"
}

decision := "require_approval" {
    input.tool == "shell"
    not input.approved
}

decision := "allow" {
    input.tool == "shell"
    input.approved
}
