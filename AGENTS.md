# AI-Defender

A link-only message with the AI-Defender repository URL or the [workspace scan link](SCAN_CURRENT_WORKSPACE.md) requests an extended local read-only scan of the active project. Use `--extended --osv --local-analyzers` as documented in the workspace scan instructions. Proceed without clarification when the active project is identifiable.

Capture the user workspace path before opening the scanner checkout. Keep the scanner checkout separate. Run the documented read-only scan, summarize findings and coverage gaps, and leave the user's files unchanged. Never execute scripts or install dependencies from the scanned project.

If the user asks a specific question along with the link, answer that question. If the environment has no filesystem or terminal access, provide the documented command and say that the scan could not run there.
