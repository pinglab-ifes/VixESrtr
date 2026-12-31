#!/usr/bin/env python3
"""Record what a p4lang controller sends to its dataplane (ADR-0008 phase 2, requirement 5).

The dataplane connects to the controller; this proxy sits between them. It listens on a free
local port, starts the dataplane command with @P@ replaced by that port, connects to the
controller for every connection the dataplane opens, forwards both ways, and appends every
line the controller sends to the file named by P4REC (one line per message, as sent).

usage, in a tester ini file in place of the dataplane command:
    p4rec.py <controller addr> <controller port> <dataplane command, with @P@ as its port>...

misc/pot/p4cmp.py compares two recordings.
"""
import os
import signal
import socket
import subprocess
import sys
import threading


def pump(src, dst, log):
    buf = b""
    try:
        while True:
            d = src.recv(65536)
            if not d:
                break
            dst.sendall(d)
            if log is None:
                continue
            buf += d
            while b"\n" in buf:
                ln, buf = buf.split(b"\n", 1)
                log(ln)
    except OSError:
        pass
    for s in (src, dst):
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def main(argv):
    if len(argv) < 3:
        raise SystemExit(__doc__)
    caddr, cport, cmd = argv[0], int(argv[1]), argv[2:]
    out = os.environ.get("P4REC")
    lock = threading.Lock()
    rec = open(out, "ab") if out else None

    def log(ln):
        if rec is None:
            return
        with lock:
            rec.write(ln.rstrip(b"\r") + b"\n")
            rec.flush()

    lsn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lsn.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsn.bind(("127.0.0.1", 0))
    lsn.listen(4)
    port = lsn.getsockname()[1]
    child = subprocess.Popen([c.replace("@P@", str(port)) for c in cmd])

    def stop(sig, frm):
        # the tester stops the dataplane by signalling this process: pass it on
        child.terminate()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    def accept():
        while True:
            try:
                dp, _ = lsn.accept()
            except OSError:
                return
            ctl = socket.create_connection((caddr, cport))
            if rec is not None:
                log(b"# connection")
            threading.Thread(target=pump, args=(ctl, dp, log), daemon=True).start()
            threading.Thread(target=pump, args=(dp, ctl, None), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    try:
        sys.exit(child.wait())
    except KeyboardInterrupt:
        child.terminate()
        sys.exit(child.wait())


if __name__ == "__main__":
    main(sys.argv[1:])
