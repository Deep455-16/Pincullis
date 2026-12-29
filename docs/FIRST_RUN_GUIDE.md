# First-Run Guided Setup Wizard

Launch Pincullis Desktop and click **Setup Wizard** in the sidebar. No IDE configuration file is modified without your explicit confirmation.

1. **Welcome**: Overview of Pincullis Desktop's fail-closed MCP security model.
2. **System Check**: Verifies Node.js version (>= 20), OS/architecture, OS sandbox availability, process tree observer, kernel `O_NOFOLLOW`, and state directory permissions.
3. **IDE Discovery**: Scans standard locations for Google Antigravity, Cursor, Claude Desktop, Visual Studio Code, and any custom registered clients.
4. **MCP Discovery**: Lists discovered MCP servers, inferred categories, transports, and initial protection statuses.
5. **Security Setup**: Choose a default policy preset (`strict`, `balanced`, `development`, or `read-only`).
6. **Integration Preview**: Identifies unprotected stdio MCP servers eligible for backup and gateway migration. Remote Streamable HTTP and legacy SSE entries remain `UNSUPPORTED / UNPROTECTED`.
7. **Activation**: Guides you to review diffs and confirm each server's protection in **MCP Servers**.
8. **Verification**: Runs protection checks and classifies each server as `PROTECTED`, `PARTIALLY_PROTECTED`, `UNPROTECTED`, or `UNKNOWN`.
9. **Dashboard**: Marks first-run setup complete and returns you to the **Overview** screen.

You can close the wizard at any step and resume it later.
