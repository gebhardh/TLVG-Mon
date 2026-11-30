"""Gemeinsame Bausteine für die tcpstate-Werkzeuge.

Hier liegt, was `tcpstate.py` (raw/scapy) und `tcpstate_async.py`
(asyncio/OS-Sockets) teilen: der HTTP-Request-Builder und die identischen
CLI-Argumente. Der zustandsabhängige Teil (`-s/--state` mit je eigener
Zustandsliste, der eigentliche Mechanismus) bleibt in den Werkzeugen selbst.
"""

import sys


def http_request(host, method, path, connection, partial=False):
    """Einen HTTP/1.1-Request als Bytes bauen.

    partial=True lässt den Header absichtlich unvollständig (kein
    abschließendes CRLFCRLF): die Verbindung bleibt in der Request-Read-Phase,
    was z. B. nginx client_header_timeout testet.
    """
    if partial:
        return (f"{method} {path} HTTP/1.1\r\n"
                f"Host: {host}\r\nUser-Agent: tcpstate\r\nX-Pad: ").encode()
    return (f"{method} {path} HTTP/1.1\r\n"
            f"Host: {host}\r\nUser-Agent: tcpstate\r\n"
            f"Connection: {connection}\r\n\r\n").encode()


def add_shared_args(p):
    """Die Argumente ergänzen, die beide Werkzeuge gemeinsam haben.

    `-s/--state` bleibt bewusst draußen: Zustandsliste und Hilfetext
    unterscheiden sich je Werkzeug.
    """
    p.add_argument("host", help="Zielhost (Name oder IP)")
    p.add_argument("-p", "--port", type=int, default=80,
                   help="Zielport (Default 80)")
    p.add_argument("-n", "--count", type=int, default=1,
                   help="Anzahl paralleler Verbindungen (Default 1)")
    p.add_argument("-t", "--hold", type=int, default=300,
                   help="Haltezeit in Sekunden, 0 = unendlich (Default 300)")
    p.add_argument("--method", default="GET", help="HTTP-Methode (Default GET)")
    p.add_argument("--path", default="/", help="HTTP-Pfad (Default /)")
    p.add_argument("--ramp", type=float, default=0.0,
                   help="Verzögerung in s zwischen dem Start der Verbindungen")
    p.add_argument("--recv-timeout", type=float, default=5.0,
                   help="Timeout beim Warten auf Server-Pakete (s)")
    return p


def require_positive_count(count):
    if count < 1:
        sys.exit("--count muss >= 1 sein")
