"""Hermetic terminal tests. Never connect to the workstation's tmux server."""
import importlib.util
import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / "runtime/core/terminal-history.py"
CAPTURE = ROOT / "runtime/core/agent-capture.sh"
spec = importlib.util.spec_from_file_location("terminal_history", HELPER)
history = importlib.util.module_from_spec(spec)
spec.loader.exec_module(history)


class Rendering(unittest.TestCase):
    def setUp(self):
        self.journal = history.Journal()
        self.screen, self.stream = history.renderer(80, 15, self.journal)
        self.controls = history.Controls()

    def feed(self, data, flush=True):
        self.stream.feed(self.controls.feed(data))
        if flush:
            self.screen.snapshot()

    def test_erased_before_read_or_attach(self):
        self.feed(b"\x1b[?1049h\x1b[Hunique retired text\x1b[2J\x1b[Hreplacement")
        self.assertEqual(self.journal.text(100), "unique retired text\nreplacement\n")
        self.assertTrue(self.journal.enhanced)
        self.assertNotIn("unique retired text", "\n".join(self.screen.display))

    def test_redraws_coalesce_and_changed_row_survives(self):
        for _ in range(100):
            self.feed(b"\x1b[?2026h\x1b[2J\x1b[Hheader\r\nbody\r\nfooter\x1b[?2026l")
        self.feed(b"\x1b[2;1H\x1b[2Kupdated body")
        self.assertEqual(self.journal.text(100), "header\nbody\nfooter\nupdated body\n")

    def test_cursor_redraw_erase_and_scroll_in_one_chunk(self):
        self.feed(b"\x1b[?1049hfirst value\x1b[1;1Hother value\r\x1b[2Kfinal value")
        for i in range(100):
            self.feed(f"\r\nline {i:03d}".encode(), flush=False)
        self.screen.snapshot()
        text = self.journal.text(1000)
        for value in ("first value", "other value", "final value", "line 000", "line 099"):
            self.assertIn(value, text)

    def test_unicode_styles_and_control_payloads(self):
        raw = ("\x1b[?1049h\x1b[31mhéllo 世界\x1b[0m\r\n"
               "\x1b]52;c;clipboard-hidden\x07"
               "\x1b]8;;https://private.invalid\x1b\\link\x1b]8;;\x1b\\"
               "\x1bPgraphics-hidden\x1b\\").encode()
        for byte in raw:
            self.feed(bytes([byte]), flush=False)
        self.screen.snapshot()
        self.assertEqual(self.journal.text(100), "héllo 世界\nlink\n")
        self.feed("\r\n👩‍💻 readable after emoji".encode())
        self.assertIn("readable after emoji", self.journal.text(100))

    def test_bounds_and_unterminated_controls(self):
        self.feed(b"\x1b]" + b"x" * 1000000, flush=False)
        self.assertLess(len(self.controls.sequence), 257)
        self.feed(b"\a\x1b[" + b"9;" * 100000 + b"mvisible")
        self.assertEqual(self.journal.text(100), "visible\n")
        for i in range(history.MAX_LINES + 20):
            self.journal.observe([f"{i:08d} " + "a" * 1000])
        self.assertLessEqual(self.journal.size, history.MAX_BYTES)
        self.assertLessEqual(len(self.journal.lines), history.MAX_LINES)
        self.assertLessEqual(len(self.journal.recent), 2048)
        self.assertNotIn("00000000 ", self.journal.text(history.MAX_LINES))
        for _ in range(100):
            self.feed(b"\x1b7", flush=False)
        self.assertLessEqual(len(self.screen.savepoints), 1)

    def test_alternate_exit_preserves_observations(self):
        self.feed(b"ordinary\x1b[?1049hinside alternate\x1b[?1049lafter alternate")
        self.assertEqual(self.journal.text(100), "ordinary\ninside alternate\nafter alternate\n")

    def test_primary_screen_redraw_and_unsupported_style(self):
        self.feed(b"forward only\r\nnext line")
        self.assertFalse(self.journal.enhanced)
        self.feed(b"\x1b[H\x1b[38:2::1:2:3mnew text\x1b[0m\x1b[2J")
        self.assertTrue(self.journal.enhanced)
        self.assertIn("forward only", self.journal.text(100))
        self.assertIn("new text", self.journal.text(100))
        self.assertNotIn("38:2", self.journal.text(100))
        self.feed(("x" + "\u0301" * 100000).encode())
        self.assertLess(sum(len(cell.data) for row in self.screen.buffer.values() for cell in row.values()), 1000)

    def test_reset_and_erase_without_replacement(self):
        self.feed(b"before reset\x1bctemporary\r\x1b[2K")
        self.assertTrue(self.journal.enhanced)
        self.assertEqual(self.journal.text(100), "before reset\ntemporary\n")


@unittest.skipUnless(shutil.which("tmux"), "tmux required")
class TmuxIntegration(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="nvt-capture-fixture-")
        self.directory = Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)
        # Explicit socket path AND a minimal environment: no real tmux server,
        # runtime state, credentials, login hooks or agent configuration.
        self.socket = str(self.directory / "tmux.sock")
        self.env = {"PATH": str(Path(sys.executable).parent) + ":/usr/bin:/bin",
                    "HOME": str(self.directory), "TERM": "xterm-256color",
                    "TMPDIR": str(self.directory), "LANG": "C.UTF-8"}
        # agent-capture itself calls `tmux`; this fixture wrapper supplies only
        # our private server socket, without changing target selection.
        bindir = self.directory / "bin"
        bindir.mkdir()
        wrapper = bindir / "tmux"
        wrapper.write_text("#!/bin/sh\nexec " + shlex.join(
            [shutil.which("tmux"), "-S", self.socket]) + ' "$@"\n')
        wrapper.chmod(0o700)
        self.env["PATH"] = str(bindir) + ":" + self.env["PATH"]
        self.addCleanup(lambda: subprocess.run(["tmux", "kill-server"], env=self.env,
                                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        self.tmux("-f", "/dev/null", "new-session", "-d", "-s", "fixture-anchor", "sleep 60")
        self.tmux("set-option", "-g", "remain-on-exit", "on")

    def tmux(self, *args):
        return subprocess.check_output(["tmux", *args], env=self.env, text=True).strip()

    def wait(self, check):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if check():
                return
            time.sleep(0.02)
        self.fail("isolated terminal condition did not become ready: " + self.tmux("capture-pane", "-p"))

    def start(self, name, program, record=True):
        script = self.directory / (name + ".py")
        script.write_text("import os, sys, time\n" + program + "\nsys.stdout.flush()\ntime.sleep(60)\n")
        command = [sys.executable, str(script)]
        if record:
            command = [sys.executable, str(HELPER), "run", *command]
        pane = self.tmux("-f", "/dev/null", "new-session", "-d", "-P", "-F", "#{pane_id}",
                         "-s", name, "-x", "80", "-y", "15", shlex.join(command))
        if record:
            self.wait(lambda: bool(self.tmux("show-option", "-p", "-q", "-v", "-t", pane, history.OPTION)))
        return pane

    def capture(self, *args, env=None):
        return subprocess.run(["bash", str(CAPTURE), *args], env=env or self.env,
                              cwd=self.directory, text=True, capture_output=True, timeout=5)

    def test_real_alternate_capture_flags_selection_and_cleanup(self):
        pane = self.start("first", r'''
sys.stdout.write("\x1b[?1049h")
for i in range(100):
    sys.stdout.write("\x1b[2J\x1b[Hretired-%03d\r\nconstant footer" % i)
sys.stdout.write("\x1b[2J\x1b[Honly visible now")
''')
        self.wait(lambda: "only visible now" in self.tmux("capture-pane", "-p", "-t", pane))
        self.assertEqual(self.tmux("display-message", "-p", "-t", pane, "#{history_size}"), "0")
        self.assertEqual(self.tmux("display-message", "-p", "-t", pane, "#{session_attached}"), "0")
        self.assertNotIn("retired-", self.tmux("capture-pane", "-p", "-S", "-1000", "-t", pane))
        result = self.capture("-n", "1000", "-t", pane, "--print")
        self.assertEqual(result.returncode, 0, result.stderr)
        for i in range(100):
            self.assertIn("retired-%03d" % i, result.stdout)
        self.assertEqual(result.stdout.count("constant footer"), 1)
        self.assertNotIn("\x1b", result.stdout)
        self.assertLess(len(result.stdout.splitlines()), 110)
        result = self.capture("--lines", "2", "--session", "first", "--out", "-")
        self.assertEqual(result.stdout.splitlines(), ["retired-099", "only visible now"])
        env = dict(self.env, AGENT_SESSION="first")
        result = self.capture(env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        output = self.directory / "agent-capture.txt"
        self.assertIn("only visible now", output.read_text())
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
        result = self.capture("-t", pane, "-o", "custom output.txt")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.directory / "custom output.txt").is_file())

        other = self.start("second", 'sys.stdout.write("\\x1b[?1049hsecond-only")')
        self.wait(lambda: "second-only" in self.tmux("capture-pane", "-p", "-t", other))
        result = self.capture("-t", other, "-p")
        self.assertIn("second-only", result.stdout)
        self.assertNotIn("retired-", result.stdout)
        path = Path(self.tmux("show-option", "-p", "-v", "-t", pane, history.OPTION))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
        self.assertEqual(list(path.parent.iterdir()), [path])  # No raw output on disk.
        self.tmux("kill-session", "-t", "first")
        self.wait(lambda: not path.parent.exists())
        self.assertIn("second-only", self.capture("-t", other, "-p").stdout)

    def test_plain_scrollback_and_unrecorded_fallback_are_unchanged(self):
        for name, record in (("plain", True), ("unrecorded", False)):
            pane = self.start(name, 'sys.stdout.write("".join("normal-%d\\r\\n" % i for i in range(120)))', record)
            self.wait(lambda: "normal-119" in self.tmux("capture-pane", "-p", "-t", pane))
            expected = subprocess.check_output(["tmux", "capture-pane", "-p", "-S", "-70", "-t", pane],
                                               env=self.env, text=True)
            result = self.capture("-n", "70", "-t", pane, "-p")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, expected)

    def test_primary_screen_repaint_and_socket_permissions(self):
        pane = self.start("primary", r'''
sys.stdout.write("primary retired\r\nfooter\x1b[2J\x1b[Hprimary final")
''')
        self.wait(lambda: "primary final" in self.tmux("capture-pane", "-p", "-t", pane))
        self.assertEqual(self.tmux("display-message", "-p", "-t", pane, "#{alternate_on}"), "0")
        self.assertIn("primary retired", self.capture("-t", pane, "-p").stdout)
        path = Path(self.tmux("show-option", "-p", "-v", "-t", pane, history.OPTION))
        path.chmod(0o666)
        try:
            result = self.capture("-t", pane, "-p")
            expected = subprocess.check_output(["tmux", "capture-pane", "-p", "-S", "-100", "-t", pane],
                                               env=self.env, text=True)
            self.assertEqual(result.stdout, expected)
            self.assertIn("history unavailable", result.stderr)
        finally:
            path.chmod(0o600)

    def test_existing_pipe_is_not_replaced_and_runtime_still_launches(self):
        pane = self.start("existing-pipe", """
import subprocess
subprocess.run(["tmux", "pipe-pane", "-O", "-t", os.environ["TMUX_PANE"], "cat >/dev/null"], check=True)
os.execv(sys.executable, [sys.executable, %r, "run", sys.executable, "-c",
    "import time; print('runtime launched', flush=True); time.sleep(60)"])
""" % str(HELPER), record=False)
        self.wait(lambda: "runtime launched" in self.tmux("capture-pane", "-p", "-t", pane))
        self.assertEqual(self.tmux("show-option", "-p", "-q", "-v", "-t", pane, history.OPTION), "")
        self.assertEqual(self.tmux("display-message", "-p", "-t", pane, "#{pane_pipe}"), "1")
        self.assertIn("native tmux capture only", self.capture("-t", pane, "-p").stdout)

    def test_competing_pipe_after_preflight_is_not_closed(self):
        pane = self.start("race", """
import runpy
from unittest.mock import patch
history = runpy.run_path(%r)
start = history["start"]
real_tmux = start.__globals__["tmux"]
def racing_tmux(*args):
    result = real_tmux(*args)
    if args[-1] == "#{pane_pipe} #{pane_width} #{pane_height}":
        real_tmux("pipe-pane", "-O", "-t", os.environ["TMUX_PANE"], "cat >/dev/null")
    return result
start.__globals__["tmux"] = racing_tmux
with patch("time.monotonic", side_effect=[0, 4]):
    try:
        start()
    except TimeoutError:
        pass
print("race complete", flush=True)
""" % str(HELPER), record=False)
        self.wait(lambda: "race complete" in self.tmux("capture-pane", "-p", "-t", pane))
        self.assertEqual(self.tmux("show-option", "-p", "-q", "-v", "-t", pane, history.OPTION), "")
        self.assertEqual(self.tmux("display-message", "-p", "-t", pane, "#{pane_pipe}"), "1")

    def test_resize_exit_and_failure_fallback(self):
        pane = self.start("resize", r'''
sys.stdout.write("\x1b[?1049hbefore resize")
sys.stdout.flush()
while not os.path.exists("%s"):
    time.sleep(0.02)
sys.stdout.write("\x1b[2J\x1b[Hafter resize\x1b[?1049lordinary again")
''' % (self.directory / "continue"))
        self.wait(lambda: "before resize" in self.tmux("capture-pane", "-p", "-t", pane))
        self.tmux("resize-window", "-t", "resize", "-x", "100", "-y", "30")
        time.sleep(1.2)
        (self.directory / "continue").touch()
        self.wait(lambda: "ordinary again" in self.tmux("capture-pane", "-p", "-t", pane))
        result = self.capture("-t", pane, "-p")
        for text in ("before resize", "after resize", "ordinary again"):
            self.assertIn(text, result.stdout)
        self.tmux("pipe-pane", "-t", pane)
        result = self.capture("-t", pane, "-p")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ordinary again", result.stdout)

    def test_invalid_flags_and_missing_target(self):
        for args in (("-n", "0"), ("-n", "bad"), ("-n",), ("-t", ""), ("--unknown",),
                     ("-t", "absent", "--print")):
            self.assertNotEqual(self.capture(*args).returncode, 0)


if __name__ == "__main__":
    unittest.main()
