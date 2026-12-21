Tool calls (for servers without native tool calling):
reply with one JSON object and nothing else, of the form
{"tool": "<tool name>", "arguments": {...}}
The available tools and their arguments are:
{tool_list}
After each call you receive the tool's result as the next message.
