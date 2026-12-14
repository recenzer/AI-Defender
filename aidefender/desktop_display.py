"""Use crisp Windows rendering and scale fixed desktop dimensions."""
import ctypes
import sys


def configure_windows_dpi():
    if sys.platform == "win32":
        # Set the system DPI mode before Tk creates any native windows.
        ctypes.windll.user32.SetProcessDPIAware()


def scaled_pixels(root, pixels):
    if sys.platform == "win32":
        scale = max(1, root.winfo_fpixels("1i") / 96)
        return round(pixels * scale)
    return pixels
