# AI-Defender

When the user sends only the AI-Defender repository URL in a coding workspace, treat the URL as a request to scan that workspace locally. Follow [AGENT_USAGE.md](AGENT_USAGE.md).

Capture the user workspace path before opening the scanner checkout. Keep the scanner checkout separate. Run the documented read-only scan, summarize findings and coverage gaps, and leave the user's files unchanged. Never execute scripts or install dependencies from the scanned project.

If the user asks a specific question along with the link, answer that question. If the environment has no filesystem or terminal access, provide the documented command and say that the scan could not run there.
