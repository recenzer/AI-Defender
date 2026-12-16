"""Offer an opt-in CLI command for per-user desktop installations."""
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
        return [(directory / "fish/conf.d/ai-defender.fish", 'fish_add_path --append --path "$HOME/.local/bin"')]
    if shell in {"sh", "dash", "ksh"}:
        return [(home / ".profile", _POSIX_PATH)]
    raise OSError("Unsupported login shell")


def _regular_contents(path):
    if not os.path.lexists(path):
        return b""
    if not stat.S_ISREG(path.lstat().st_mode):
        raise OSError("Expected a regular file")
    return path.read_bytes()


def install_unix_cli(executable, home, shell):
    binary = home / ".local/bin" / _COMMAND
    current = _regular_contents(binary)
    if os.path.lexists(binary) and not current.startswith(f"#!/bin/sh\n{_MARKER}\n".encode()):
        raise FileExistsError("An existing CLI command is not managed by the installer")
    visible = shutil.which(_COMMAND)
    if visible and (not binary.exists() or not os.path.samefile(visible, binary)):
        raise FileExistsError("An existing CLI command is already on PATH")

    files = []
    if str(binary.parent) not in os.get_exec_path():
        files = _shell_files(home, shell)
        for path, _ in files:
            _regular_contents(path)

    binary.parent.mkdir(parents=True, exist_ok=True)
    command = shlex.quote(str(executable))
    fallback = ('if [ ! -r /dev/fuse ] || [ ! -w /dev/fuse ]; then export APPIMAGE_EXTRACT_AND_RUN=1; fi\n'
                if sys.platform == "linux" else "")
    script = f'#!/bin/sh\n{_MARKER}\n{fallback}exec {command} --cli "$@"\n'
    _replace_file(binary, script.encode(), 0o755)

    for path, line in files:
        if _MARKER.encode() not in _regular_contents(path).splitlines():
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


def remove_unix_cli(home, shell):
    binary = home / ".local/bin" / _COMMAND
    files = dict(_shell_files(home, shell))
    if shell == "bash":
        files.update((home / name, _POSIX_PATH) for name in (".bash_profile", ".bash_login", ".profile"))
    for path, line in files.items():
        if not path.is_symlink() and path.is_file():
            original = _regular_contents(path)
            cleaned = original.replace(_shell_block(line), b"", 1)
            if cleaned != original:
                _replace_file(path, cleaned, stat.S_IMODE(path.stat().st_mode))
    if not binary.is_symlink() and _regular_contents(binary).startswith(f"#!/bin/sh\n{_MARKER}\n".encode()):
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

        shell = Path(os.environ.get("SHELL") or pwd.getpwuid(os.getuid()).pw_shell).name
        try:
            if remove:
                remove_unix_cli(home, shell)
            else:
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


def configure_windows_cli_path(directory, *, remove):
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
            if owned != directory:
                return
            updated = _windows_path_parts(path, directory, remove=True)
        else:
            replacing = owned and owned != directory
            base = _windows_path_parts(path, owned, remove=True) if replacing else path
            updated = _windows_path_parts(base, directory)
            if updated != base:
                winreg.SetValueEx(install, "CLIPath", 0, winreg.REG_SZ, directory)
            elif replacing:
                winreg.DeleteValue(install, "CLIPath")
        if updated != path:
            winreg.SetValueEx(environment, "Path", 0, kind, updated)
        if remove:
            winreg.DeleteValue(install, "CLIPath")
    ctypes.windll.user32.SendMessageTimeoutW(0xFFFF, 0x001A, 0, "Environment", 0x0002, 2000, None)
