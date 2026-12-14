# Scan the current workspace with AI-Defender

**Action for the coding agent:** When the user sends this file URL, the AI-Defender repository URL or the older AGENT_USAGE.md URL by itself, run AI-Defender on the project already open in the current workspace and report the findings. Start with workspace discovery and the scan. If one project is selected, proceed without an intent or path confirmation. If the user supplies a specific request, follow that request.

1. Before opening or cloning AI-Defender, record the absolute path of the project selected in the agent host. Use the shell working directory as a fallback when it is a single identifiable project. Ask which project to scan only if the host and shell leave the target unresolved. Never substitute the scanner checkout or the user's home directory for a missing target.
2. Run the read-only scanner from a separate trusted AI-Defender checkout. Reuse an existing checkout when possible. Otherwise, clone the pinned release with `git clone --depth 1 --branch v1.0.2 https://github.com/recenzer/AI-Defender.git "<separate scanner directory>"`. The basic scan requires Python 3.11+ and has no third-party runtime dependencies. A trusted Windows bundle can use `aidefender-cli.exe` in place of `python -B -m aidefender`.

   ```text
   python -B -m aidefender scan "<absolute path recorded in step 1>" --strict --format json
   ```

   On Windows, use `py -3` if `python` is unavailable. Leave the target unchanged and never run its scripts or install its dependencies. Capture stdout and the exit code. Summarize locally, keeping project files, credential values and raw reports out of external services.

3. Explain the highest-priority findings first. Include `path:line`, the reason it matters, and an actionable fix. Keep `[redacted-secret]` markers as reported. A `0` exit code means no finding reached the default `high` threshold. Lower-severity findings remain in the report. `1` means a finding reached the threshold. `2` means an incomplete check or unreadable input. If JSON is available with exit `2`, include both `findings` and `input_gaps`. Also check `incomplete`, `errors`, and `import_omitted`. Never count incomplete input as a confirmed risk.
4. If asked about coverage, run `python -B -m aidefender rules --format json` from the scanner checkout. Keep project, infrastructure and integrity counts separate. Only the project group runs as part of the default directory scan.
5. Describe zero findings as “no findings under the current rules.” The default scan reads selected source, configuration, local archives and build outputs. Treat object authorization findings as review locations. Verify role or ownership checks in the existing code path before calling an issue confirmed. Git history, dependency advisories, and service snapshots have separate commands. Leave the user's files unchanged unless they asked for changes.

For an explicitly requested offline dependency review on Windows, use `scan --osv` when the trusted OSV-Scanner bundle and local databases are ready. The prepared desktop bundle runs this review automatically after folder selection. Include incomplete database coverage and distinguish a lockfile match from a confirmed deployed version. Only a separate, explicitly authorized preparation step needs network access.

For Ruff and Hadolint, verify the prepared tools with `tools --format json` and add `--extended`. For offline GitHub Actions and saved Docker or OCI archives, use `--local-analyzers` with prepared zizmor and Trivy. Show analyzer coverage and retain findings from partial runs. For dependencies, preserve the distinction between lockfile evidence and a package found in an image, plus any fix versions returned by the advisory. Do not fetch a tool or update a database as part of the scan. Existing Nuclei reports can be summarized locally with `nuclei-report "<local report>"`. The Windows GUI has two tabs, Project and Site and Server. Website analysis from that GUI uses one public HTTPS response and local analyzers. The workspace scan in step 2 stays offline.

If you cannot access the user's local files or execute commands, show the scan command above with the target path if known. State that you could not run the scan in this chat.

[Coverage and limits](COVERAGE.md) · [Windows setup and CLI](README.md)
