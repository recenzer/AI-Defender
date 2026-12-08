# Run AI-Defender from a coding agent

AI-Defender is an offline source, configuration, and secret scanner. Use a current copy of this repository and Python 3.11 or newer. The regular scan has no third-party runtime dependencies. The target is a directory on the same machine as the agent.

If the user shares this link by itself in a coding workspace, treat it as a request for a read-only scan of that workspace. If the user asks a specific question with the link, answer that question.

1. Identify the user's current workspace and use it as the target. Find the existing AI-Defender checkout or clone the GitHub repository that serves this page into a separate directory if you have network and filesystem access. Run from the AI-Defender checkout. Never execute scripts or install dependencies from the target project for this scan.
2. Run `python -B -m aidefender scan "<absolute workspace directory>" --strict --format json`. Substitute an actual path. On Windows, try `py -3` if `python` is unavailable. Capture both stdout and the exit code. Keep the report local unless the user requests sharing it.
3. Explain the highest-priority findings first. Include `path:line`, the reason it matters, and an actionable fix. A `0` exit code means no finding reached the default `high` threshold. Lower-severity findings remain in the report. `1` means a finding reached the threshold. `2` means an incomplete check or unreadable input. If JSON is available with exit `2`, include both the findings and the reported gaps.
4. Describe zero findings as “no findings under the current rules.” The default scan reads selected source and configuration files. Git history, dependency advisories, and service snapshots have separate commands. Leave the user's files unchanged unless they asked for changes.

If you cannot access the user's local files or execute commands, show the user the command from step 2 with the target path if known. State that you could not run the scan in this chat.

[Coverage and limits](COVERAGE.md) · [Windows setup and CLI](README.md)
