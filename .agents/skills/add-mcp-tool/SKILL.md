---
name: add-mcp-tool
description: Checklist for adding a new MCP tool to snc-cribl-mcp - operations function, tool registration with described params, server registration, tests, and verification.
---

# Adding a New Tool

Follow this checklist:

1. **Create operations function** in `src/snc_cribl_mcp/operations/<resource>.py`
   - Make it async
   - Accept: client factory, product, timeout_ms, ctx
   - Return: list of serialized items or error response dict

2. **Create tool registration** in `src/snc_cribl_mcp/tools/list_<resource>.py`
   - Import `ToolConfig` and `generic_list_tool` from `tools/common.py`
   - Define `register(app, deps)` function using `@app.tool()` decorator
   - Reference `tools/list_sources.py` as the canonical example
   - Type every parameter with a described alias from `tools/params.py` (add one when none fits); the description is the
     only parameter documentation a client model sees, and `test_tool_param_descriptions.py` fails without it

3. **Register the tool** in `src/snc_cribl_mcp/server.py`
   - Add import in the tools section
   - Call `register()` in `_register_capabilities()`

4. **Add tests** in `tests/unit/test_<resource>.py`
   - Test successful collection with mocked HTTP responses
   - Test error handling (validation errors, timeouts)
   - Test edge cases (empty responses, missing fields)

5. **Verify before committing:**

   ```bash
   uv run ruff format && uv run ruff check --fix && uv run ty check && uv run pytest
   ```
