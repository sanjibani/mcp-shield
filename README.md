# mcp-shield

**MCP server for mcp-shield** — talk to your data from Claude, Cursor, or any MCP client.

## What you can do with it

```
You:   "Find every record updated this week and group them by status."
Claude: *calls the appropriate MCP tools, summarises the result*

You:   "Create a new record with these fields..."
Claude: *calls the create tool, confirms the result*
```

## Install

```bash
pip install -e .
```

## Configure

```bash
export MCP_SHIELD_USERNAME="..."
export MCP_SHIELD_PASSWORD="..."
```

### Who uses this?

1. **API Partners** building tools on top of mcp-shield.
2. **Power users / agencies** doing their own custom integrations.

If you don't have credentials yet, contact mcp-shield support to get set up.

## Use with Claude Desktop

Add to `~/Library/Application Support/Claude/claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "mcp_shield": {
      "command": "mcp_shield",
      "env": {
        "MCP_SHIELD_USERNAME": "your-username",
        "MCP_SHIELD_PASSWORD": "your-password"
      }
    }
  }
}
```

## Use with Claude Code

```bash
claude mcp add mcp_shield -- mcp_shield \
  --env MCP_SHIELD_USERNAME=your-user --env MCP_SHIELD_PASSWORD=your-pass
```

## Tools

| Tool | Type | What it does |
| --- | --- | --- |
| `health_check` | Diagnostic | Verifies credentials by hitting a known endpoint |

(TODO: list your actual tools here once defined)

## Development

```bash
pip install -e ".[dev]"
pytest
mcp_shield
```

## License

MIT.

## See also

- [Model Context Protocol spec](https://modelcontextprotocol.io)
- [MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk)
- [awesome-mcp-servers](https://github.com/punkpeye/awesome-mcp-servers)