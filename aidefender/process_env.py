"""Use the system library search path for native external programs."""

import os
import sys


def system_process_env():
    env = os.environ.copy()
    if sys.platform == "linux" and getattr(sys, "frozen", False):
        original = env.pop("LD_LIBRARY_PATH_ORIG", None)
        if original is None:
            env.pop("LD_LIBRARY_PATH", None)
        else:
            env["LD_LIBRARY_PATH"] = original
    return env
