"""Offer an opt-in CLI command for per-user desktop installations."""
import json
import ntpath
import os
from pathlib import Path
import shlex
import shutil
import stat
import sys
from tempfile import NamedTemporaryFile


_COMMAND = "aidefender-cli"
_MARKER = "# AI-Defender CLI"
_WRAPPER_HEADER = f"#!/bin/sh\n{_MARKER}\n".encode()
_SHELL_CONFIGS = b"# AI-Defender shell configs: "
_BASH_FILES = (".bash_profile", ".bash_login", ".profile", ".bashrc")
_FISH_PATH = 'fish_add_path --append --path "$HOME/.local/bin"'
_POSIX_PATH = (
    'case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) export PATH="${PATH:+$PATH:}$HOME/.local/bin" ;; esac'
)


def native_executable():
    if not getattr(sys, "frozen", False):
        return None
    if sys.platform == "linux" and os.environ.get("APPIMAGE"):
        executable = Path(os.environ["APPIMAGE"]).resolve()
        return executable if executable.is_file() else None
    if sys.platform == "darwin":
        executable = Path(sys.executable).resolve()
        if "AppTranslocation" in executable.parts:
            return None
        for bundle in executable.parents:
            if bundle.suffix == ".app" and not bundle.is_relative_to("/Volumes"):
                return executable
    return None


def _shell_files(home, shell):
    if shell == "bash":
        login = next((home / name for name in (".bash_profile", ".bash_login")
                      if (home / name).is_file()), home / ".profile")
        return [(login, _POSIX_PATH), (home / ".bashrc", _POSIX_PATH)]
    if shell == "zsh":
        directory = Path(os.environ.get("ZDOTDIR", ""))
        return [((directory if directory.is_absolute() else home) / ".zshrc", _POSIX_PATH)]
    if shell == "fish":
        config = Path(os.environ.get("XDG_CONFIG_HOME", ""))
        directory = config if config.is_absolute() else home / ".config"
        return [(directory / "fish/conf.d/ai-defender.fish", _FISH_PATH)]
    if shell in {"sh", "dash", "ksh"}:
        return [(home / ".profile", _POSIX_PATH)]
    raise OSError("Unsupported login shell")


def _regular_contents(path):
    if not os.path.lexists(path):
        return b""
    if not stat.S_ISREG(path.lstat().st_mode):
        raise OSError("Expected a regular file")
    return path.read_bytes()


def _recorded_shell_files(wrapper):
    if not wrapper.startswith(_WRAPPER_HEADER + _SHELL_CONFIGS):
        return {}
    record = wrapper[len(_WRAPPER_HEADER) + len(_SHELL_CONFIGS):].partition(b"\n")[0]
    try:
        paths = json.loads(record)
    except ValueError:
        return {}
    if not isinstance(paths, list):
        return {}
    files = {}
    for path in (Path(value) for value in paths if isinstance(value, str) and "\0" not in value):
        if path.is_absolute():
            if path.name in (*_BASH_FILES, ".zshrc"):
                files[path] = _POSIX_PATH
            elif path.parts[-3:] == ("fish", "conf.d", "ai-defender.fish"):
                files[path] = _FISH_PATH
    return files


def install_unix_cli(executable, home, shell):
    binary = home / ".local/bin" / _COMMAND
    current = _regular_contents(binary)
    if os.path.lexists(binary) and not current.startswith(_WRAPPER_HEADER):
        raise FileExistsError("An existing CLI command is not managed by the installer")
    visible = shutil.which(_COMMAND)
    if visible and (not binary.exists() or not os.path.samefile(visible, binary)):
        raise FileExistsError("An existing CLI command is already on PATH")

    files = _shell_files(home, shell)
    for path, _ in files:
        _regular_contents(path)

    binary.parent.mkdir(parents=True, exist_ok=True)
    command = shlex.quote(str(executable))
    fallback = ('if [ ! -r /dev/fuse ] || [ ! -w /dev/fuse ]; then export APPIMAGE_EXTRACT_AND_RUN=1; fi\n'
                if sys.platform == "linux" else "")
    recorded = _recorded_shell_files(current) | dict(files)
    configs = json.dumps([str(path) for path in recorded]).encode()
    script = f'{fallback}exec {command} --cli "$@"\n'.encode()
    _replace_file(binary, _WRAPPER_HEADER + _SHELL_CONFIGS + configs + b"\n" + script, 0o755)

    for path, line in files:
        if _shell_block(line) not in _regular_contents(path):
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("ab") as stream:
                stream.write(_shell_block(line))


def _replace_file(path, content, mode):
    with NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(content)
            stream.close()
            temporary.chmod(mode)
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def _shell_block(line):
    return f"\n{_MARKER}\n{line}\n".encode()


def remove_unix_cli(home):
    binary = home / ".local/bin" / _COMMAND
    wrapper = b"" if binary.is_symlink() else _regular_contents(binary)
    files = _recorded_shell_files(wrapper)
    # Older wrappers did not record their shell files.
    files.update((home / name, _POSIX_PATH) for name in (*_BASH_FILES, ".zshrc"))
    files[home / ".config/fish/conf.d/ai-defender.fish"] = _FISH_PATH
    files.update(_shell_files(home, "zsh"))
    files.update(_shell_files(home, "fish"))
    for path, line in files.items():
        if not path.is_symlink() and path.is_file():
            original = _regular_contents(path)
            cleaned = original.replace(_shell_block(line), b"", 1)
            if cleaned != original:
                _replace_file(path, cleaned, stat.S_IMODE(path.stat().st_mode))
    if wrapper.startswith(_WRAPPER_HEADER):
        binary.unlink()


def offer_unix_cli(root, *, force=False, remove=False):
    from tkinter import messagebox

    executable = native_executable()
    if executable is None or os.environ.get("AIDEFENDER_NO_CLI_SETUP") == "1":
        return
    home = Path.home()
    state = home / ".local/share/ai-defender/cli-path-choice"
    if not force and state.is_file():
        return
    prompt = ("Убрать команду aidefender-cli и добавленные программой строки из настроек оболочки?"
              if remove else "Добавить команду aidefender-cli в PATH текущего пользователя?\n\n"
              "После этого команда будет доступна в новом терминале.")
    if messagebox.askyesno("AI-Defender в терминале", prompt, parent=root):
        import pwd

        try:
            if remove:
                remove_unix_cli(home)
            else:
                shell = Path(os.environ.get("SHELL") or pwd.getpwuid(os.getuid()).pw_shell).name
                install_unix_cli(executable, home, shell)
        except OSError:
            messagebox.showwarning(
                "AI-Defender в терминале",
                "Не удалось изменить настройку. Проверь доступ к ~/.local/bin и настройкам оболочки.",
                parent=root,
            )
            return
    try:
        state.parent.mkdir(parents=True, exist_ok=True)
        state.touch()
    except OSError:
        pass


def _windows_path_parts(value, directory, *, remove=False):
    entries = value.split(";") if value else []
    if remove:
        return ";".join(item for item in entries if item != directory)
    canonical = ntpath.normcase(ntpath.normpath(directory))
    if any(item.strip() and ntpath.normcase(ntpath.normpath(ntpath.expandvars(item.strip().strip('"')))) == canonical
           for item in entries):
        return value
    return ";".join([*entries, directory])


def configure_windows_cli_path(directory, *, remove=False, refresh=False):
    import ctypes
    import winreg

    if not ntpath.isabs(directory) or ";" in directory:
        raise ValueError("Invalid install path")
    registry = winreg.HKEY_CURRENT_USER
    with winreg.CreateKeyEx(registry, r"Software\recenzer\AI-Defender", 0,
                            winreg.KEY_READ | winreg.KEY_SET_VALUE) as install, \
            winreg.CreateKeyEx(registry, "Environment", 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as environment:
        try:
            owned = winreg.QueryValueEx(install, "CLIPath")[0]
        except FileNotFoundError:
            owned = ""
        try:
            path, kind = winreg.QueryValueEx(environment, "Path")
        except FileNotFoundError:
            path, kind = "", winreg.REG_EXPAND_SZ
        if kind not in {winreg.REG_EXPAND_SZ, winreg.REG_SZ}:
            raise OSError("Unknown PATH registry type")
        if remove:
            if not owned or ntpath.normcase(owned) != ntpath.normcase(directory):
                return
            updated = _windows_path_parts(path, owned, remove=True)
            owner = ""
        else:
            owns_entry = owned and owned in path.split(";")
            if refresh and (not owns_entry or ntpath.normcase(owned) == ntpath.normcase(directory)):
                return
            base = _windows_path_parts(path, owned, remove=True) if owns_entry else path
            updated = _windows_path_parts(base, directory)
            owner = directory if updated != base else ""
            if owns_entry and owner:
                updated = ";".join(directory if item == owned else item for item in path.split(";"))
        if updated != path:
            winreg.SetValueEx(environment, "Path", 0, kind, updated)
        if owner and owner != owned:
            winreg.SetValueEx(install, "CLIPath", 0, winreg.REG_SZ, owner)
        elif owned and not owner:
            winreg.DeleteValue(install, "CLIPath")
    ctypes.windll.user32.SendMessageTimeoutW(0xFFFF, 0x001A, 0, "Environment", 0x0002, 2000, None)
