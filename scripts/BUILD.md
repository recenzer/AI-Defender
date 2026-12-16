# Desktop release verification

## Build verified desktop packages

On Windows x64, run `py -3.12 -B scripts/build.py`. On Ubuntu 24.04 x86-64, run
`python3.12 -B scripts/build.py` after installing the Linux prerequisites below.
The script builds the package for its current OS. It installs the pinned build
tools into a temporary Python environment, builds from the committed revision,
runs the matching release verifier, and prints the directory of verified files.
It does not publish to GitHub. Windows verification also needs Git and Node.js
24+ on PATH. Pass `--installer` for the public package format, or omit it to build the portable archive. See [the platform requirements](#build-a-native-installer).

Use `--output` to choose a new output directory, `--use-current-env` with an
existing pinned build environment, or `--wheelhouse` with local copies of the
pinned wheels. Without `--output`, final archives stay in a system temporary
directory for review. Intermediate files are removed. A failed verification
does not copy any package to the requested output.

## Build the macOS Finder application

On Apple Silicon or Intel macOS with native CPython 3.12 and Tcl/Tk, run
`python3.12 -B scripts/build.py`. The script creates an architecture-specific
ZIP containing `AI-Defender.app`. The verifier extracts it and opens the app
using Launch Services. Add `--screenshot` on a Mac with a desktop session to
capture the opened window. GitHub Actions runs this check on both architectures.

The bundle uses ad-hoc signing. Gatekeeper may require first-launch approval
in System Settings under Privacy & Security. Developer ID signing and Apple
notarization are separate from this build.
The first extended desktop scan offers to download verified analyzers and public database caches.
Prepared local analyzers can also be placed in a `tools` directory next to the app
or under `~/Library/Application Support/AI-Defender/tools`.

## Build and verify the Linux archive

Build distributable Linux archives on Debian 12 x86-64 with CPython 3.12 and Tcl/Tk 8.6. The release workflow uses the official `python:3.12-bookworm` container with Git, binutils, `libtcl8.6` and `libtk8.6`. Ubuntu 24.04 x86-64 or WSL2 can also build a local candidate with `python3-venv`, `python3-tk`, Git and binutils. Keep the build and extracted application on a Linux filesystem so the executable bits and relative symlinks stay intact.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: --require-hashes -r scripts/linux-requirements.txt
work="$(mktemp -d)"
.venv/bin/python -B scripts/build_linux.py --output "$work/release"
version="$(.venv/bin/python -B -m aidefender --version)"
.venv/bin/python -B scripts/verify_linux.py "$work/release/AI-Defender-$version-linux-x86_64.tar.gz"
```

The archive contains both native launchers, the bundled Python and Tk runtime, the source revision, and a separate SHA-256 manifest. The verifier extracts it and checks exit codes, JSON, and rule coverage with Python absent from PATH. Add `--desktop` to verify that the desktop launcher opens its main window. Install `xdotool` and use an X11 display or run the verifier under `xvfb-run -a`. On WSL2 with WSLg, run `./AI-Defender` from the extracted directory and check a project on the Windows drive. The website check needs system Node.js 24+. SSH and Docker need Linux OpenSSH. The desktop can download its native analyzers and advisory databases on first extended scan. The public AppImage bundles Node.js, while this portable archive expects a separately available Node.js for the website check.

The Linux archive workflow builds the selected commit on pull requests and manual runs. It tests the same archive on Debian 12, Debian 13, Ubuntu 24.04, Fedora 45 and Arch Linux before making the verified candidate available as a workflow artifact. [Linux release workflow](../.github/workflows/linux-release.yml)

## Verify the Windows release

Use a trusted checkout on Windows x64, CPython 3.12 x64 with Tk and pip, Git, and Node.js 24+. Run from the repository root in PowerShell. Python 3.11+ is sufficient for ordinary source scans. The specific build tools and Windows binaries here target CPython 3.12.

## Build a local candidate

Keep the tool environment outside the tracked sources. Install the pinned tools with a current pip that supports `--python`. If a reviewed wheelhouse is available, append `--no-index --find-links <directory>` to the installation command.

```powershell
python -I -m venv --without-pip .venv
python -I -m pip --isolated --python .\.venv\Scripts\python.exe install --only-binary=:all: --require-hashes -r .\scripts\windows-requirements.txt
$candidate = Join-Path ([IO.Path]::GetTempPath()) "ai-defender-$([Guid]::NewGuid().ToString('N'))"
.\.venv\Scripts\python.exe -B -X utf8 .\scripts\build_release.py --output $candidate
```

Check each exit code. Choose a new output directory for each build. The builder requires a clean tracked tree and reads the committed files from a Git archive. The result contains a source ZIP, a Windows ZIP with two launchers and their shared directory, a wheel, `REVISION.txt` and `SHA256SUMS.txt`. It never deploys, publishes or signs the files.

## Verify the build

Run the verifier using the host Python with pip. It executes binaries and tests from the archives, so use only a trusted local build of the checked-out revision. The adjacent checksums detect accidental changes. They cannot establish provenance on their own.

```powershell
python -I -B -X utf8 .\scripts\verify_release.py $candidate
```

The verifier extracts both ZIP files into a fresh temporary directory. It compares catalogs, exercises a Unicode project path with unsafe, corrected and incomplete inputs, checks the packaged JavaScript collector loads with no request, and verifies the release wheel. It installs the wheel in a separate environment using `--no-deps --no-index`. It replays the release fixtures through each packaged CLI with Python removed from PATH. Source tests and native GUI checks are separate gates.

## Run the full local validation

Set the following paths only to trusted local installations. The extra integration tests use temporary repositories, an offline npm project, local listeners, test keys, a read-only Windows security snapshot and a disposable AppContainer. A Windows desktop session is required for the Tk tests.

```powershell
$env:AIDEFENDER_TEST_TK = '1'
$env:AIDEFENDER_TEST_PYTHON = (Get-Command python.exe).Source
$env:AIDEFENDER_TEST_GIT = (Get-Command git.exe).Source
$env:AIDEFENDER_TEST_NODE = (Get-Command node.exe).Source
$env:AIDEFENDER_TEST_NPM_CLI = Join-Path (Split-Path -Parent $env:AIDEFENDER_TEST_NODE) 'node_modules\npm\bin\npm-cli.js'
$env:AIDEFENDER_TEST_OPENSSL = 'C:\Program Files\Git\usr\bin\openssl.exe'
$env:AIDEFENDER_TEST_SSHD = (Get-Command sshd.exe).Source
$env:AIDEFENDER_TEST_SSH_KEYGEN = (Get-Command ssh-keygen.exe).Source
$env:AIDEFENDER_TEST_WINDOWS_SNAPSHOT = '1'
$env:AIDEFENDER_TEST_WINDOWS_APPCONTAINER = '1'
python -B -X utf8 -m unittest discover -s tests
python -B -X utf8 tests\verify_rules.py
node --test 'tests/*.test.mjs'
```

The optional version-range tests require the `packaging` module in the test interpreter. Review all skips, including IPv6 if the host denies even the unisolated positive control. Report skipped checks separately. Open `AI-Defender.exe` from the extracted Windows ZIP and check a synthetic project, a corrected project, and the Site and Server form with local test doubles. Do not send test requests to real servers.

## Verify the optional local preview

The default candidate, its checksums and the built-in rule counts must remain independent of the optional tools. Use a separate Windows x64 checkout or output directory. With the verified build environment above, create a fresh local bundle and prepare its independent tools. Use `--from-directory` with the reviewed archives, binary and license instead of `--download` to build offline.

```powershell
.\.venv\Scripts\python.exe -I -B -m PyInstaller --log-level WARN --workpath build\extended-preview --distpath dist\extended-preview scripts\windows.spec
python -I -B scripts\prepare_tools.py --download --output dist\extended-preview\AI-Defender\tools
python -I -B scripts\prepare_site_tools.py --from-directory C:\path\to\reviewed-site-tools --output dist\extended-preview\AI-Defender\tools\site
.\dist\extended-preview\AI-Defender\aidefender-cli.exe tools --format json
```

The input directory for `prepare_site_tools.py` must contain the pinned `node.exe`, `aidefender-header-facts.exe`, both npm archives and the Node and Nuclei license files. The script checks sizes and SHA-256 against `aidefender/tool_files.py` and `scripts/prepare_site_tools.py`. The two npm archives come from the npm registry. The helper is built from `tools/sitefacts` with Go 1.27.5 on Windows x64 using `go build -mod=readonly -buildvcs=false -trimpath -ldflags "-s -w -buildid=" -o aidefender-header-facts.exe .`.

Copy `scripts/PREVIEW.txt`, the application license and notice, and the Python and Tk licenses into the preview bundle. Keep both tool directories beside the local executable. The `tools` command checks the three project and CSP packages. Preparing the `tools/site` directory and starting a website check also verify the required website files. An absolute `AIDEFENDER_TOOLS_DIR` lets the Python suite use those same files. Set `AIDEFENDER_TEST_TK=1` to exercise the two tabs and report display. The website integration test uses a captured response with the real local analyzers. The direct `http-snapshot --extended` command still needs Node.js 24+ on PATH.

To include offline dependency checks, prepare `tools\osv` in the preview bundle and place a copy of the bundled help at `OSV-PREVIEW.txt`. The latter keeps the selected OSV checks visible if the tool directory goes missing.

~~~powershell
python -I -B scripts/prepare_osv.py --download --linux --output dist\extended-preview\AI-Defender\tools\osv
Copy-Item -LiteralPath scripts\PREVIEW.txt -Destination dist\extended-preview\AI-Defender\OSV-PREVIEW.txt
~~~

Use `--from-directory` with the pinned binary, its license, and prepared database archives and metadata for offline builds. Use `--refresh-databases` only as a separate maintenance step with network access. No package manifests are sent during database preparation. The optional `--linux` pack adds Debian and Alpine OSV exports and a compact Ubuntu LTS archive derived from Canonical's official feed. For an offline build, use a previously prepared source directory with all selected archives. The Python suite can point `AIDEFENDER_TOOLS_DIR` to the prepared `tools` directory. The OSV integration tests create a synthetic database to check affected, corrected, stale and incomplete results.

The local preview is for testing. Keep the application, Python and Tk licenses with it. See `tools/SOURCES.txt` and the separate tool licenses before considering redistribution. The release builder does not download the engines or put their binaries in a public archive.

Ubuntu package inventories use a bounded, per-scan projection of the verified Canonical ZIP. Each temporary archive is limited to 2 MiB of advisory JSON and contains entries for the exact release and source package names in the input. Matching still runs through the pinned OSV-Scanner. Supported existing caches need no conversion. Exercise projection limits and partial results with `python -B -X utf8 -m unittest discover -s tests -p test_osv_scanner.py`. The real Linux-inventory fixtures also exercise native OSV matching against the prepared executables.

## Release review checks

The basic project scan includes read-only checks for supported archives, build output directories and selected application authorization patterns. Run `python -B -X utf8 -m unittest discover -s tests -p test_release_review.py -v` and `python -B -X utf8 tests/verify_rules.py` before bundling. With the optional tools prepared, also run the native local analyzer tests below.

In the Windows app, check the project report at the default window size and at the minimum supported size. Confirm that package groups start collapsed, that the caption shows the available source and fix context, and that Repeat compares to the last complete report after a local fixture correction. Repeat with incomplete input and verify that the report does not mark inaccessible findings as resolved. Copying should preserve group details.

### Prepare the offline GitHub Actions and image tools

In a separate trusted directory, save the Windows x64 wheel from [zizmor 1.33.1 on PyPI](https://pypi.org/project/zizmor/1.33.1/#files) as `zizmor.whl` and the Windows x64 ZIP from [Trivy v0.77.0](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0) as `trivy.zip`. Use the archive and executable hashes pinned in `scripts/prepare_local_analyzers.py` and `aidefender/tool_files.py`. Use your verified Trivy executable to fetch the public DB in a separate maintenance session with network access. The uncompressed DB uses about 2 GB.

```powershell
& 'C:\Reviewed\trivy.exe' --cache-dir 'C:\Reviewed\cache' image --download-db-only --db-repository mirror.gcr.io/aquasec/trivy-db:2 --skip-version-check --disable-telemetry
python -I -B scripts/prepare_local_analyzers.py --source 'C:\Reviewed' --output dist\extended-preview\AI-Defender\tools
Copy-Item -LiteralPath scripts\PREVIEW.txt -Destination dist\extended-preview\AI-Defender\LOCAL-ANALYZERS-PREVIEW.txt
```

Keep the tools and caches outside project-controlled paths. Use a fresh cache for refresh, then replace the bundle's `tools\trivy\cache\db` with the verified `cache\db` while the application is closed. Source CLI users opt in with `scan --local-analyzers`. The desktop uses prepared analyzers in extended mode. The CLI enables the optional analyzers with `--local-analyzers` or when its existing packaged defaults apply. Explicit flags make CLI and CI runs reproducible. Trivy uses local archive input, offline scanning and an in-memory analysis cache. The Java lookup DB is separate and is not included in this preview. [Air-gap options](https://trivy.dev/docs/latest/guide/advanced/air-gap/)

To run the native tests, set `AIDEFENDER_TOOLS_DIR` to the prepared `tools` directory and `AIDEFENDER_TEST_LOCAL_ANALYZERS=1`. Then run `python -B -X utf8 -m unittest discover -s tests -p test_local_analyzers.py -v`.

## Build a native installer

Add `--installer` to `scripts/build.py` on the target OS. It verifies the portable
build first, then packages it with a hash-pinned Node.js executable and its
license. Windows requires NSIS 3.11 (`makensis` on PATH or
`AIDEFENDER_MAKENSIS` pointing to it). macOS uses the system `hdiutil`.
Linux builds the AppImage with pinned AppImageKit executables. The packaging
step needs HTTPS access and keeps downloads in temporary storage. Windows Setup offers per-user PATH registration for the CLI. AppImage and the installed macOS application make the same offer at first interactive launch. The macOS executable accepts `--cli` when invoked from a terminal.

The installers workflow tests Setup in a disposable Windows profile, mounts and
copies the DMG before opening the app on both Mac architectures, and runs the same
AppImage in Debian, Ubuntu, Fedora and Arch containers without system Node.
The verifier routes the generated installers through the update manager's asset selection and SHA-256 checks before exercising them. On the public builds, Windows opens Setup, Linux replaces the current AppImage, and macOS opens the DMG for installation in Finder. The macOS app and Windows installer may require platform trust confirmation.

## Build with a publisher signature

The local installer build can use a publisher identity already configured on the build host. Only trusted maintainer environments should have access to signing keys.

- Windows uses SignTool from the Windows SDK. Configure `AIDEFENDER_WINDOWS_CERT_THUMBPRINT` with the certificate thumbprint from the current user's certificate store. The build signs and verifies Setup and both application launchers. Set `AIDEFENDER_SIGNTOOL` if SignTool is outside PATH, and `AIDEFENDER_WINDOWS_TIMESTAMP_URL` to choose another timestamp service.
- macOS uses the macOS keychain. Set `AIDEFENDER_MAC_SIGN_IDENTITY` to the Developer ID Application identity and `AIDEFENDER_MAC_NOTARY_PROFILE` to a previously configured `notarytool` keychain profile. The build signs the app and DMG, submits the DMG for notarization and validates the stapled ticket before producing its checksum.

Run `scripts/build.py --installer` on each target platform. An unsuccessful signing or notarization command aborts the configured build. The default workflow on public pull requests runs without publisher credentials. [Microsoft SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/using-signtool-to-sign-a-file) · [Apple notarization](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow/)

## Publish a stable release

Commit the version and changelog, then run **Native desktop installers** on
`main` with **Publish a release containing the four tested installers** selected.
Once Windows, both macOS runners and the Linux compatibility matrix pass, the
workflow creates or resumes a draft for the version in `pyproject.toml`. It
validates each installer against its build checksum, uploads the four installers,
checks GitHub's uploaded digests, and publishes the release. GitHub generates
two source archive links automatically.

Use `python3 -B scripts/publish_release.py path/to/artifacts` to print the
checked file list locally. Build checksums remain available in the workflow
artifacts.
