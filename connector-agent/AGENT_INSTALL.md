# Bundled connector agent 2.0

The maintained installation and operations instructions are in
[Agent Installation Guide](../docs/AGENT_INSTALLATION_GUIDE.md).

Use Python 3.11+ and the `adpct-agent-2.0.0.zip` bundle. Install optional OS and
DB modules in the same agent environment; no separate DB daemon is required.
The bundle contains application wheels, while pip downloads target-compatible
third-party dependencies. Native Solaris/AIX/HP-UX runtime certification remains
pending; these systems can be scanned through a supported SSH gateway.

For implementation limits and the distinction between available code and actual
server verification, see [Platform Coverage](../docs/PLATFORM_COVERAGE.md).
