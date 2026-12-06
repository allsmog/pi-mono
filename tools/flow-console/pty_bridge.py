"""Attach one real Pi process to a POSIX PTY; exchange bounded JSON lines with Node."""

import codecs
import errno
import fcntl
import json
import os
import pty
import select
import signal
import struct
import subprocess
import sys
import termios
import time


def emit(value):
    sys.stdout.write(json.dumps(value, ensure_ascii=True) + "\n")
    sys.stdout.flush()


def related_processes(leader):
    """Pi's descendants, including detached ones in their own sessions, and orphans left in Pi's session."""
    try:
        listing = subprocess.run(
            ["ps", "-A", "-o", "pid=,ppid="], capture_output=True, text=True, timeout=5, check=False
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return set()
    children = {}
    pids = []
    for line in listing.splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[0].isdigit() and fields[1].isdigit():
            pid, parent = int(fields[0]), int(fields[1])
            pids.append(pid)
            children.setdefault(parent, []).append(pid)
    found = set()
    pending = [leader]
    while pending:
        for child in children.get(pending.pop(), []):
            if child not in found:
                found.add(child)
                pending.append(child)
    for pid in pids:
        try:
            if os.getsid(pid) == leader:
                found.add(pid)
        except OSError:
            pass
    found.discard(os.getpid())
    return found


def signal_processes(pids, signum):
    # Signal whole groups first so a process cannot fork past the per-process signals.
    groups = set()
    for pid in pids:
        try:
            groups.add(os.getpgid(pid))
        except OSError:
            pass
    groups.discard(os.getpgrp())
    for group in groups:
        try:
            os.killpg(group, signum)
        except OSError:
            pass
    for pid in pids:
        try:
            os.kill(pid, signum)
        except OSError:
            pass


def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as stat:
            return stat.read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return True


def main():
    # The server, not browser input, chooses the executable, argv, and working directory.
    config = json.loads(sys.stdin.buffer.raw.readline(131072))
    pid, master = pty.fork()
    if pid == 0:
        os.chdir(config["cwd"])
        os.execvpe(config["command"], config["args"], config["env"])

    def resize(cols, rows):
        fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    def stop(_signum=None, _frame=None):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    resize(config["cols"], config["rows"])
    os.set_blocking(master, False)
    decoder = codecs.getincrementaldecoder("utf-8")("replace")
    incoming = bytearray()
    pending = bytearray()
    status = None
    try:
        while True:
            readable, writable, _ = select.select([master, sys.stdin.fileno()], [master] if pending else [], [], 0.2)
            if master in writable:
                try:
                    written = os.write(master, pending)
                    del pending[:written]
                except BlockingIOError:
                    pass
            if master in readable:
                try:
                    data = os.read(master, 65536)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    data = b""
                if not data:
                    break
                output = decoder.decode(data)
                if output:
                    emit({"type": "output", "data": output})
            if sys.stdin.fileno() in readable:
                data = os.read(sys.stdin.fileno(), 65536)
                if not data:
                    break
                incoming.extend(data)
                if len(incoming) > 262144:
                    break
                while b"\n" in incoming:
                    line, _, remainder = incoming.partition(b"\n")
                    incoming = bytearray(remainder)
                    message = json.loads(line)
                    if message["type"] == "input":
                        pending.extend(message["data"].encode("utf-8"))
                        if len(pending) > 262144:
                            raise ValueError("Terminal input backlog exceeded")
                    elif message["type"] == "resize":
                        resize(message["cols"], message["rows"])
            child, child_status = os.waitpid(pid, os.WNOHANG)
            if child:
                status = child_status
                # Read the remaining terminal output before reporting the exit.
                while True:
                    try:
                        data = os.read(master, 65536)
                    except (BlockingIOError, OSError):
                        break
                    if not data:
                        break
                    emit({"type": "output", "data": decoder.decode(data)})
                break
    except KeyboardInterrupt:
        pass
    finally:
        # Tools Pi started in their own sessions (for example detached analyzers) are not in its
        # process group. Collect them while Pi is still their ancestor: closing the PTY hangs Pi up.
        stragglers = related_processes(pid) - {pid} if status is None else set()
        os.close(master)
        if status is None:
            try:
                os.killpg(pid, signal.SIGHUP)
            except ProcessLookupError:
                pass
            signal_processes(stragglers, signal.SIGHUP)
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                child, child_status = os.waitpid(pid, os.WNOHANG)
                if child:
                    status = child_status
                    break
                time.sleep(0.02)
            if status is None:
                try:
                    os.killpg(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                _, status = os.waitpid(pid, 0)
            signal_processes([straggler for straggler in stragglers if alive(straggler)], signal.SIGTERM)
            deadline = time.monotonic() + 1
            while time.monotonic() < deadline and any(alive(straggler) for straggler in stragglers):
                time.sleep(0.02)
            signal_processes([straggler for straggler in stragglers if alive(straggler)], signal.SIGKILL)
        tail = decoder.decode(b"", final=True)
        if tail:
            emit({"type": "output", "data": tail})
        emit({"type": "status", "state": "exited", "exitCode": os.waitstatus_to_exitcode(status)})


if __name__ == "__main__":
    main()
