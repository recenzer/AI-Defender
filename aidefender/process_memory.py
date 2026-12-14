"""Read the resident memory of a running local analyzer on the supported desktop hosts."""
from contextlib import contextmanager
import ctypes
import os
from pathlib import Path
import sys


@contextmanager
def resident_memory(pid):
    if sys.platform == "linux":
        path = Path("/proc") / str(pid) / "statm"
        page_size = os.sysconf("SC_PAGE_SIZE")

        def read():
            try:
                return int(path.read_text(encoding="ascii").split()[1]) * page_size
            except (OSError, ValueError, IndexError):
                return 0

        yield read
        return

    if sys.platform != "win32":
        yield lambda: 0
        return

    from ctypes import wintypes

    class MemoryCounters(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
            (name, ctypes.c_size_t) for name in (
                "PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage", "QuotaPagedPoolUsage",
                "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage",
            )
        ]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    open_process = kernel.OpenProcess
    open_process.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    open_process.restype = wintypes.HANDLE
    close_handle = kernel.CloseHandle
    close_handle.argtypes = (wintypes.HANDLE,)
    process_info = kernel.K32GetProcessMemoryInfo
    process_info.argtypes = (wintypes.HANDLE, ctypes.POINTER(MemoryCounters), wintypes.DWORD)
    process_info.restype = wintypes.BOOL
    handle = open_process(0x0400 | 0x0010, False, pid)  # PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
    counters = MemoryCounters()
    counters.cb = ctypes.sizeof(counters)

    def read():
        return counters.WorkingSetSize if handle and process_info(handle, ctypes.byref(counters), counters.cb) else 0

    try:
        yield read
    finally:
        if handle:
            close_handle(handle)
