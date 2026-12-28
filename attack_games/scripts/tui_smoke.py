#!/usr/bin/env python3
"""Drive the real TUI in a Unix pseudo-terminal and check visible state."""

from __future__ import annotations

import fcntl
import os
import pathlib
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import termios
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
BINARY = ROOT / "target" / "debug" / "attack_games"
MOVE = re.compile(rb"\x1b\[(\d+);(\d+)H")
CSI = re.compile(rb"\x1b\[[0-?]*[ -/]*[@-~]")
OSC = re.compile(rb"\x1b\][^\x07]*(?:\x07|\x1b\\)")


class Smoke:
    def __init__(self) -> None:
        if not BINARY.exists():
            raise RuntimeError("binary missing; run `cargo build` first")
        self.rows, self.cols = 45, 140
        self.master, slave = pty.openpty()
        fcntl.ioctl(
            slave, termios.TIOCSWINSZ, struct.pack("HHHH", self.rows, self.cols, 0, 0)
        )
        env = dict(os.environ, TERM="xterm-256color")
        self.process = subprocess.Popen(
            [str(BINARY)],
            stdin=slave,
            stdout=slave,
            stderr=slave,
            cwd=ROOT,
            env=env,
            close_fds=True,
        )
        os.close(slave)
        os.set_blocking(self.master, False)
        self.captured = bytearray()

    def read_available(self) -> None:
        while select.select([self.master], [], [], 0)[0]:
            try:
                chunk = os.read(self.master, 65536)
            except BlockingIOError:
                return
            except OSError:
                return
            if not chunk:
                return
            self.captured.extend(chunk)

    def plain(self) -> bytes:
        """Captured bytes with ANSI stripped and skipped blanks materialized.

        ratatui positions the cursor absolutely and skips unchanged blank
        cells instead of printing spaces, so `MoveTo(row, col)` sequences are
        expanded to spaces to reconstruct the visible text.
        """
        raw = bytes(self.captured)
        out = bytearray()
        row, col = 1, 1
        i = 0
        while i < len(raw):
            move = MOVE.match(raw, i)
            if move:
                target_row, target_col = int(move.group(1)), int(move.group(2))
                if target_row > row:
                    out.extend(b"\n" * (target_row - row))
                    row, col = target_row, 1
                if target_row == row and target_col > col:
                    out.extend(b" " * (target_col - col))
                col = target_col
                row = target_row
                i = move.end()
                continue
            byte = raw[i]
            if byte == 0x1B:
                sequence = CSI.match(raw, i) or OSC.match(raw, i)
                i = sequence.end() if sequence else i + 1
                continue
            if byte == 0x0A:
                out.append(byte)
                row += 1
                col = 1
            elif byte == 0x0D:
                col = 1
            elif byte < 0x80:
                out.append(byte)
                col += 1
            elif byte >= 0xC2:
                width = 1 if byte < 0xE0 else 2 if byte < 0xF0 else 3
                out.extend(raw[i : i + 1 + width])
                i += width
                col += 1
            i += 1
        return bytes(out)

    def resize(self) -> None:
        """Nudges the pseudo-terminal size to force a complete repaint.

        ratatui clears its back buffer when the terminal size changes, so the
        next frame prints every visible cell — unchanged text included —
        instead of only the cells that differ from the previous frame.
        """
        self.cols = 141 if self.cols == 140 else 140
        fcntl.ioctl(
            self.master, termios.TIOCSWINSZ, struct.pack("HHHH", self.rows, self.cols, 0, 0)
        )

    def wait_for_all(self, *texts: str, timeout: float = 15) -> None:
        self.captured.clear()
        deadline = time.monotonic() + timeout
        needles = [text.encode() for text in texts]
        while time.monotonic() < deadline:
            self.read_available()
            output = self.plain()
            if all(needle in output for needle in needles):
                self.captured.clear()
                return
            if self.process.poll() is not None:
                raise AssertionError(
                    f"TUI exited early with {self.process.returncode}: {output!r}"
                )
            # Keep forcing full repaints so text that ratatui would only
            # partially redraw (unchanged letters are skipped) is captured
            # completely once its surrounding state settles.
            self.resize()
            time.sleep(0.02)
        raise AssertionError(f"timed out waiting for {texts!r}; output={self.plain()!r}")

    def wait_for(self, text: str, timeout: float = 15) -> None:
        self.wait_for_all(text, timeout=timeout)

    def send(self, keys: str) -> None:
        os.write(self.master, keys.encode())

    def close(self) -> None:
        if self.process.poll() is None:
            self.send("q")
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.send_signal(signal.SIGTERM)
                self.process.wait(timeout=5)
        self.read_available()
        os.close(self.master)


def main() -> None:
    smoke = Smoke()
    try:
        smoke.wait_for_all("Attack Games", "CIPHER", "ADVERSARY")

        # Adversary cycling: with the OTP fixed, only compatible choices are
        # visited (Optimal likelihood); the cipher never changes.
        smoke.send("\x1b[B" * 2)  # Game -> Cipher -> Adversary
        smoke.send("\x1b[D")  # Random -> Optimal
        smoke.wait_for_all("Optimal", "One-time")
        smoke.send("\x1b[C")  # Optimal -> Random guessing
        smoke.send("\x1b[B" * 6)  # Adversary -> length -> m0 -> m1 -> trials -> parameter -> Seed

        # Seed field: Game -> Cipher -> Adversary -> length -> m0 -> m1 -> trials -> parameter -> seed.
        smoke.send("\r123\r")
        smoke.send("s")
        smoke.wait_for_all("Completed: 1000", "Trials: 1000")

        # Increase trials so pause/resume can be observed deterministically.
        smoke.send("1")
        smoke.wait_for_all("CIPHER", "ADVERSARY")
        smoke.send("\x1b[A" * 2)  # seed -> parameter -> trials
        smoke.send("\r")
        smoke.send("\x7f" * 4)
        smoke.send("0\r")  # trial count 0 is invalid: start must be refused
        smoke.wait_for_all("Invalid:", "disabled")
        smoke.send("s")
        # Still able to return to the configuration screen: the run was refused.
        smoke.send("3")
        smoke.wait_for("EXHAUSTIVE")
        smoke.send("1")
        smoke.wait_for_all("configuration", "> Trials: 0")
        smoke.send("\r")
        smoke.send("\x7f")
        smoke.send("1000000\r")
        smoke.send("s")
        smoke.wait_for("running")
        smoke.send("p")
        smoke.wait_for("paused")
        smoke.send("p")
        smoke.wait_for("running")
        smoke.send("c")
        smoke.wait_for("cancelled")

        smoke.send("r")
        smoke.wait_for("running")
        smoke.send("c")
        smoke.wait_for("cancelled")

        smoke.send("3")
        smoke.wait_for_all(
            "SECURITY",
            "PASS",
            "uniform key",
            "0.00000000",
            "0 ADVANTAGE",
            "NOT",
            "MODELED",
            "0.00390625",
        )
        smoke.send("q")
        smoke.process.wait(timeout=5)
        if smoke.process.returncode != 0:
            raise AssertionError(f"TUI returned {smoke.process.returncode}")
        print("TUI smoke test passed: preview, compatible adversary cycling, invalid-start refusal, start/complete, pause/resume, cancel/restart, security table, quit")
    finally:
        smoke.close()


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"TUI smoke test failed: {error}", file=sys.stderr)
        raise
