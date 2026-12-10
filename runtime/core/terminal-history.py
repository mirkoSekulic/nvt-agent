#!/usr/bin/env python3
"""Pane-local, bounded text observations, not a harness transcript or ANSI log.

tmux pipe-pane supplies output before a browser attaches. A read-only VT parser
observes completed/retired rows; repeated rendered rows are coalesced. Nothing
is sent back to the terminal. History lives only in this pipe's process memory.
"""
import codecs
from collections import OrderedDict, deque
import os
from pathlib import Path
import re
import select
import shlex
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata


OPTION = "@nvt-terminal-history"
MAX_LINES = 20000
MAX_BYTES = 4 * 1024 * 1024
MAX_RESPONSE = MAX_BYTES + 1024
MAX_COLUMNS = 512
MAX_ROWS = 200


def tmux(*args):
    return subprocess.check_output(["tmux", *args], stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   timeout=2, text=True).strip()


class Journal:
    def __init__(self):
        self.lines = deque()
        self.size = 0
        # Coalesce repeated rows, including intermediate clear/redraw frames.
        # This is deliberately a readable observation log, not lossless replay.
        self.recent = OrderedDict()
        self.enhanced = False

    def observe(self, rows):
        for row in rows:
            line = "".join(c for c in row if ord(c) >= 32 and not 127 <= ord(c) < 160).rstrip()
            if not line:
                continue
            line = line.encode("utf-8")[:4096].decode("utf-8", "ignore")
            if line not in self.recent:
                size = len(line.encode("utf-8")) + 1
                self.lines.append((line, size))
                self.size += size
            self.recent[line] = None
            self.recent.move_to_end(line)
            while len(self.recent) > 2048:
                self.recent.popitem(last=False)
            while len(self.lines) > MAX_LINES or self.size > MAX_BYTES:
                _, size = self.lines.popleft()
                self.size -= size

    def text(self, count):
        return "".join(line + "\n" for line, _ in list(self.lines)[-count:])


class Controls:
    """Bound escape sequences and discard OSC/DCS/APC/PM/SOS payloads.

    In particular titles, hyperlinks, clipboard data and graphics are not text
    history. Filtering also prevents unterminated strings/CSI from accumulating
    unbounded state in the VT parser. Decode before filtering (UTF-8 may contain
    bytes that look like C1 controls).
    """
    def __init__(self):
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self.state = "text"
        self.sequence = ""
        self.combining = 0

    def feed(self, data):
        output = []
        for char in self.decoder.decode(data):
            if self.state == "string":
                if char in {"\a", "\x9c"}:
                    self.state = "text"
                elif char == "\x1b":
                    self.state = "string-escape"
            elif self.state == "string-escape":
                self.state = "text" if char == "\\" else "string"
            elif self.state == "escape":
                if char in "]P_^X":
                    self.state = "string"
                elif char == "[":
                    self.sequence = "\x1b["
                    self.state = "csi"
                elif char in "()%#":
                    self.sequence = "\x1b" + char
                    self.state = "charset"
                else:
                    output.append("\x1b" + char)
                    self.state = "text"
            elif self.state == "charset":
                output.append(self.sequence + char)
                self.sequence = ""
                self.state = "text"
            elif self.state in {"csi", "discard-csi"}:
                if self.state == "csi":
                    self.sequence += char
                    if len(self.sequence) > 256:
                        self.sequence = ""
                        self.state = "discard-csi"
                if "@" <= char <= "~":
                    if self.state == "csi" and re.fullmatch(r"\x1b\[[0-9;? >]*[@-~]", self.sequence):
                        output.append(self.sequence)
                    self.sequence = ""
                    self.state = "text"
                elif char in {"\x18", "\x1a"}:
                    self.sequence = ""
                    self.state = "text"
            elif char == "\x1b":
                self.state = "escape"
            elif char == "\x9b":
                self.sequence = "\x1b["
                self.state = "csi"
            elif char in {"\x90", "\x98", "\x9d", "\x9e", "\x9f"}:
                self.state = "string"
            elif ord(char) >= 32 or char in "\r\n\b\t":
                self.combining = self.combining + 1 if unicodedata.combining(char) else 0
                if self.combining <= 16:
                    output.append(char)
        return "".join(output)


def renderer(columns, rows, journal):
    # Only the recorder needs this dependency; ordinary capture retains its
    # tmux fallback even when running tools from an older installed image.
    import pyte
    from wcwidth import wcwidth

    class Screen(pyte.Screen):
        def reset(self):
            if hasattr(self, "cursor"):
                self.snapshot()
                if any(row.strip() for row in self.display):
                    journal.enhanced = True
            super().reset()

        def snapshot(self):
            if self.dirty:
                journal.observe(self.display)
                self.dirty.clear()

        def erase_in_display(self, *args, **kwargs):
            if any(row.strip() for row in self.display):
                journal.enhanced = True
            self.snapshot()
            super().erase_in_display(*args, **kwargs)

        def draw(self, data):
            row = self.buffer.get(self.cursor.y, {})
            if any(cell.data.strip() for col, cell in row.items() if col >= self.cursor.x):
                # Cursor-addressed replacement also occurs in primary-screen
                # TUIs. Never turn ordinary forward-only output into a journal.
                journal.enhanced = True
                self.snapshot()
            # pyte stops a draw chunk at unsupported zero-width characters.
            # Ignore joiners/variation selectors rather than losing all text
            # after an emoji; this observer does not reproduce grapheme layout.
            data = "".join(c for c in data if wcwidth(c) > 0 or unicodedata.combining(c))
            super().draw(data)
            # Bound a cell even when cursor movement revisits it repeatedly
            # with additional combining marks across separate input chunks.
            y, x = self.cursor.y, self.cursor.x - 1
            if x < 0:
                y, x = y - 1, self.columns - 1
            if y >= 0 and x in self.buffer.get(y, {}):
                cell = self.buffer[y][x]
                if len(cell.data) > 32:
                    self.buffer[y][x] = cell._replace(data=cell.data[:32])

        def erase_in_line(self, *args, **kwargs):
            how = args[0] if args else 0
            row = self.buffer.get(self.cursor.y, {})
            if any(cell.data.strip() for col, cell in row.items()
                   if how == 2 or how == 0 and col >= self.cursor.x or how == 1 and col <= self.cursor.x):
                journal.enhanced = True
            self.snapshot()
            super().erase_in_line(*args, **kwargs)

        def delete_lines(self, *args, **kwargs):
            if any(row.strip() for row in self.display[self.cursor.y:]):
                journal.enhanced = True
            self.snapshot()
            super().delete_lines(*args, **kwargs)

        def delete_characters(self, *args, **kwargs):
            journal.enhanced = True
            self.snapshot()
            super().delete_characters(*args, **kwargs)

        def erase_characters(self, *args, **kwargs):
            journal.enhanced = True
            self.snapshot()
            super().erase_characters(*args, **kwargs)

        def index(self):
            bottom = self.margins.bottom if self.margins else self.lines - 1
            if self.cursor.y == bottom:
                self.snapshot()
            super().index()

        def reverse_index(self):
            self.snapshot()
            super().reverse_index()

        def cursor_position(self, *args, **kwargs):
            # Includes cursor-addressed redraws with no erase sequence, even
            # when several complete frames arrive in one pipe read.
            self.snapshot()
            previous = (self.cursor.y, self.cursor.x)
            super().cursor_position(*args, **kwargs)
            if (self.cursor.y, self.cursor.x) < previous and any(row.strip() for row in self.display):
                journal.enhanced = True

        def carriage_return(self):
            self.snapshot()
            super().carriage_return()

        def save_cursor(self):
            self.savepoints.clear()  # DEC save/restore is one slot, not a stack.
            super().save_cursor()

        def set_mode(self, *modes, **kwargs):
            if kwargs.get("private") and any(m in {47, 1047, 1049} for m in modes):
                self.snapshot()
                journal.enhanced = True
                super().reset()
            # Ignore unknown modes rather than retaining an arbitrary set.
            supported = {1, 3, 5, 6, 7, 25} if kwargs.get("private") else {4, 20}
            super().set_mode(*(m for m in modes if m in supported), **kwargs)

        def reset_mode(self, *modes, **kwargs):
            if kwargs.get("private") and any(m in {47, 1047, 1049} for m in modes):
                self.snapshot()
                super().reset()
            if kwargs.get("private") and 2026 in modes:
                self.snapshot()  # End of a synchronized terminal update.
            super().reset_mode(*modes, **kwargs)

    screen = Screen(min(MAX_COLUMNS, max(1, columns)), min(MAX_ROWS, max(1, rows)))
    return screen, pyte.Stream(screen)


def request(path, count):
    # Not an authorization boundary within a container. Still refuse symlinks,
    # other users' sockets, and externally writable history directories.
    directory = os.lstat(Path(path).parent)
    info = os.lstat(path)
    if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.getuid()
            or directory.st_mode & 0o077 or not stat.S_ISSOCK(info.st_mode)
            or info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise ValueError("unsafe history socket")
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(2)
        connection.connect(path)
        connection.sendall(str(min(count, MAX_LINES)).encode("ascii") + b"\n")
        data = bytearray()
        while chunk := connection.recv(65536):
            data.extend(chunk)
            if len(data) > MAX_RESPONSE:
                raise ValueError("oversized history response")
    # A single-byte status and plain UTF-8 avoid JSON escape expansion.
    if bytes(data[:1]) not in {b"0", b"1"}:
        raise ValueError("invalid history response")
    return data[:1] == b"1", data[1:].decode("utf-8")


def record(path, pane, columns, rows, server):
    os.umask(0o077)
    journal = Journal()
    screen, stream = renderer(columns, rows, journal)
    controls = Controls()
    last_resize = time.monotonic()
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(path)
        os.chmod(path, 0o600)
        listener.listen(4)
        os.set_blocking(0, False)
        try:
            while True:
                readable, _, _ = select.select([0, listener], [], [], 0.1)
                # Prioritize already queued terminal output before answering a
                # capture. Limit each turn so continuous output cannot starve it.
                for _ in range(16):
                    try:
                        data = os.read(0, 16384)
                    except BlockingIOError:
                        break
                    if not data:
                        return
                    stream.feed(controls.feed(data))
                screen.snapshot()
                if listener in readable:
                    connection, _ = listener.accept()
                    with connection:
                        connection.settimeout(0.5)
                        try:
                            count = b""
                            while len(count) < 32 and not count.endswith(b"\n"):
                                chunk = connection.recv(32 - len(count))
                                if not chunk:
                                    break
                                count += chunk
                            if not count.endswith(b"\n") or not count.strip().isdigit():
                                continue
                            count = min(MAX_LINES, max(1, int(count)))
                            connection.sendall((b"1" if journal.enhanced else b"0")
                                               + journal.text(count).encode("utf-8"))
                        except (OSError, ValueError):
                            pass
                if time.monotonic() - last_resize >= 1:
                    columns, rows = map(int, tmux("-S", server, "display-message", "-p", "-t", pane,
                                                 "#{pane_width} #{pane_height}").split())
                    screen.resize(min(MAX_ROWS, max(1, rows)), min(MAX_COLUMNS, max(1, columns)))
                    last_resize = time.monotonic()
        finally:
            Path(path).unlink(missing_ok=True)
            Path(path).parent.rmdir()


def start():
    pane = os.environ.get("TMUX_PANE", "")
    if not pane.startswith("%") or not pane[1:].isdigit():
        raise ValueError("not in a tmux pane")
    info = tmux("display-message", "-p", "-t", pane,
                "#{pane_pipe} #{pane_width} #{pane_height}").split()
    if info[0] != "0":
        raise ValueError("pane already has an output pipe")
    server = tmux("display-message", "-p", "-t", pane, "#{socket_path}")
    directory = tempfile.mkdtemp(prefix="nvt-terminal-")
    path = str(Path(directory) / "history.sock")
    command = shlex.join([sys.executable, str(Path(__file__).resolve()), "record", path,
                          pane, *info[1:], server])
    try:
        # Check inside tmux's command queue too. `pipe-pane -o` is a toggle,
        # so it would CLOSE a competing pipe rather than leave it alone.
        tmux("if-shell", "-F", "-t", pane, "#{pane_pipe}", "",
             shlex.join(["pipe-pane", "-O", "-t", pane, command]))
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            try:
                request(path, 1)
                tmux("set-option", "-p", "-t", pane, OPTION, path)
                return
            except (OSError, ValueError):
                time.sleep(0.02)
        raise TimeoutError("history recorder did not start")
    except Exception:
        # The recorder normally cleans up; handle failure before its bind too.
        if Path(directory).is_dir() and not list(Path(directory).iterdir()):
            Path(directory).rmdir()
        raise


def capture(target, count):
    path = tmux("show-options", "-p", "-q", "-v", "-t", target, OPTION)
    if not path:
        return False
    used, text = request(path, count)
    if used:
        sys.stdout.write(text)
    return used


def main():
    mode, *args = sys.argv[1:]
    if mode == "run" and args:
        try:
            start()
        except (OSError, ValueError, subprocess.SubprocessError):
            # Capture is auxiliary: don't prevent the configured runtime from
            # starting or replace another owner's pipe when recording fails.
            print("terminal-history: recorder unavailable; native tmux capture only", file=sys.stderr)
        if os.environ.get("TMUX_PANE"):
            tmux("set-option", "-p", "-t", os.environ["TMUX_PANE"], "@nvt-runtime-exec", "1")
        os.execvp(args[0], args)
    elif mode == "record" and len(args) == 5:
        record(args[0], args[1], int(args[2]), int(args[3]), args[4])
    elif mode == "capture" and len(args) == 2:
        # Exit 3 asks agent-capture to retain the native tmux behavior.
        try:
            return 0 if capture(args[0], int(args[1])) else 3
        except (OSError, ValueError, subprocess.SubprocessError):
            print("agent-capture: history unavailable; using native tmux capture", file=sys.stderr)
            return 3
    else:
        raise ValueError("invalid terminal history invocation")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        # Never include terminal data, command arguments, or environment here.
        sys.exit("terminal-history: recorder unavailable")
