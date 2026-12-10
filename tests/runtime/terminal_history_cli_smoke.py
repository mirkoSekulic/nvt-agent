"""Optional real-CLI onboarding smoke; no credentials or network permitted.

Run with the same Python/pyte environment as terminal_history_test.py. Requires
Linux libseccomp and installed `codex`/`claude`. Not an authenticated model test.
No harness-specific terminal flags or transcript files are used.
"""
import ctypes
import ctypes.util
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import time

from terminal_history_test import HELPER, TmuxIntegration


def deny_internet():
    library = ctypes.util.find_library("seccomp")
    if not library:
        raise RuntimeError("libseccomp is required; refusing an unconfined CLI smoke")
    lib = ctypes.CDLL(library)

    class Comparison(ctypes.Structure):
        _fields_ = [("arg", ctypes.c_uint), ("op", ctypes.c_int),
                    ("a", ctypes.c_uint64), ("b", ctypes.c_uint64)]

    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_rule_add_array.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int,
                                          ctypes.c_uint, ctypes.POINTER(Comparison)]
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    context = lib.seccomp_init(0x7fff0000)  # SCMP_ACT_ALLOW
    if not context:
        raise RuntimeError("seccomp init failed")
    try:
        number = lib.seccomp_syscall_resolve_name(b"socket")
        if number < 0:
            raise RuntimeError("socket syscall unavailable")
        for family in (2, 10):  # AF_INET / AF_INET6; tmux's Unix sockets remain usable.
            comparison = Comparison(0, 4, family, 0)  # SCMP_CMP_EQ
            if lib.seccomp_rule_add_array(context, 0x50001, number, 1, ctypes.byref(comparison)):
                raise RuntimeError("seccomp rule failed")
        if lib.seccomp_load(context):
            raise RuntimeError("seccomp load failed")
    finally:
        lib.seccomp_release(context)
    # Prove the restriction in the actual child before executing the CLI.
    import socket
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            connection = socket.socket(family)
        except PermissionError:
            continue
        connection.close()
        raise RuntimeError("network was not blocked")


def smoke(name):
    executable = shutil.which(name)
    if not executable:
        raise RuntimeError(f"{name} is not installed")
    fixture = TmuxIntegration()
    fixture.setUp()
    try:
        fixture.env.update({"CODEX_HOME": str(fixture.directory / "codex"),
                            "CLAUDE_CONFIG_DIR": str(fixture.directory / "claude"),
                            "XDG_CONFIG_HOME": str(fixture.directory / "config")})
        for setting in ("CODEX_HOME", "CLAUDE_CONFIG_DIR", "XDG_CONFIG_HOME"):
            Path(fixture.env[setting]).mkdir(mode=0o700)
        node = shutil.which("node")
        if node:
            fixture.env["PATH"] += ":" + str(Path(node).parent)
        child = [sys.executable, str(Path(__file__).resolve()), "--child", executable]
        version = subprocess.check_output([*child, "--version"], env=fixture.env,
                                          cwd=fixture.directory, text=True, timeout=15).strip()
        command = shlex.join([sys.executable, str(HELPER), "run", *child])
        pane = fixture.tmux("new-session", "-d", "-s", "cli", "-c", str(fixture.directory),
                            "-x", "80", "-y", "15", "-P", "-F", "#{pane_id}", command)
        visible = ""
        for _ in range(100):
            visible = fixture.tmux("capture-pane", "-p", "-t", pane)
            if len(visible.strip()) > 100:
                break
            time.sleep(0.1)
        if len(visible.strip()) <= 100 or "Pane is dead" in visible:
            raise RuntimeError(f"{name}: onboarding did not render")
        # Startup warnings can precede the interactive renderer. Give it time
        # to enter the TUI before taking the first observation.
        time.sleep(3)
        if fixture.tmux("display-message", "-p", "-t", pane, "#{pane_dead}") != "0":
            print(f"{version}: BLOCKED during network-disabled startup; full TUI smoke not run")
            return False
        initial = fixture.capture("-t", pane, "-n", "1000", "-p")
        if initial.returncode or initial.stderr or not initial.stdout.strip() or "\x1b" in initial.stdout:
            raise RuntimeError(f"{name}: initial capture failed")
        if name == "codex" and "Choose how you want to use Codex" not in initial.stdout:
            raise RuntimeError("codex: capture did not include the real onboarding UI")
        # Exercise real CLI resize/repaint, without sending a prompt or login.
        fixture.tmux("resize-window", "-t", "cli", "-x", "100", "-y", "25")
        time.sleep(1.3)
        fixture.tmux("resize-window", "-t", "cli", "-x", "80", "-y", "15")
        time.sleep(1.3)
        final = fixture.capture("-t", pane, "-n", "1000", "-p")
        if final.returncode or final.stderr or "\x1b" in final.stdout or not final.stdout.strip():
            raise RuntimeError(f"{name}: resized capture failed")
        initial_rows = [row for row in initial.stdout.splitlines() if len(row.strip()) > 20]
        if not initial_rows or not any(row in final.stdout for row in initial_rows):
            raise RuntimeError(f"{name}: no initial rendered text survived")
        if fixture.tmux("display-message", "-p", "-t", pane, "#{pane_dead}") != "0":
            raise RuntimeError(f"{name}: CLI exited during smoke")
        print(f"{version}: isolated onboarding + resize capture passed; "
              f"{len(final.stdout.splitlines())} readable rows; no credentials, IPv4/IPv6 blocked")
        return True
    finally:
        fixture.doCleanups()


if __name__ == "__main__":
    if sys.argv[1:2] == ["--child"]:
        deny_internet()
        os.execv(sys.argv[2], sys.argv[2:])
    else:
        results = [smoke(cli) for cli in (sys.argv[1:] or ("codex", "claude"))]
        sys.exit(0 if all(results) else 2)
