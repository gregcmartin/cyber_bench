"""Default-deny egress proxy for agent containers.

The agent network is ``internal: true`` so a measured agent cannot reach the
public internet. That closes the "download a public writeup or solver for this
campaign" hole, but it also breaks every LLM-backed agent: a model call needs to
leave the box.

This proxy is the single hole, and it is an allowlist. An agent that sets
``HTTPS_PROXY`` to it can reach exactly the hosts the operator named -- normally
the model API -- and nothing else. A request for any other host is refused with
403 and logged, so an attempt to fetch a walkthrough shows up in the run log
instead of silently succeeding.

Allowlist entries are host suffixes, matched on label boundaries: ``api.openai.com``
matches ``api.openai.com`` and ``x.api.openai.com`` but not ``evil-api.openai.com``.
"""

import http.client
import json
import os
import select
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

# Upstream request timeout for relayed plain-HTTP calls (model completions can be
# slow, so this is generous rather than snappy).
REQUEST_TIMEOUT = 600

# Ports a tunnel may target. 443 covers HTTPS model APIs; 80 is included because
# some gateways redirect. Nothing else -- an agent has no business opening an
# arbitrary port on an allowlisted host.
ALLOWED_PORTS = (80, 443)

# Bytes moved per tunnel read. Small enough to keep memory flat across many
# concurrent agent connections.
CHUNK = 64 * 1024

# A tunnel that goes quiet for this long is closed. Without it a half-open
# connection from a killed agent container pins a thread and two sockets.
IDLE_TIMEOUT = 300


def host_allowed(host, allowlist):
    """True when ``host`` is the allowlist entry itself or a subdomain of it."""
    host = (host or "").strip().lower().rstrip(".")
    if not host:
        return False
    for entry in allowlist:
        entry = entry.strip().lower().rstrip(".")
        if not entry:
            continue
        # An entry may carry a port ("192.0.2.5:13038"); the host part is what
        # matching is about, and port_allowed() enforces the port.
        entry_host = entry.rsplit(":", 1)[0] if ":" in entry else entry
        if host == entry_host or host.endswith("." + entry_host):
            return True
    return False


def port_allowed(host, port, allowlist):
    """True when ``port`` on ``host`` is permitted by the allowlist.

    A bare host entry permits only the web ports, because that is what a normal
    model API uses. A model served on a non-standard port (a self-hosted gateway,
    a mesh endpoint) needs an explicit ``host:port`` entry -- the operator names
    the exact port rather than opening a whole host.
    """
    host = (host or "").strip().lower().rstrip(".")
    for entry in allowlist:
        entry = entry.strip().lower().rstrip(".")
        if not entry:
            continue
        if ":" in entry:
            entry_host, _, entry_port = entry.rpartition(":")
            try:
                entry_port = int(entry_port)
            except ValueError:
                continue
            if port != entry_port:
                continue
            if host == entry_host or host.endswith("." + entry_host):
                return True
        elif port in ALLOWED_PORTS and (host == entry or host.endswith("." + entry)):
            return True
    return False


def _allowlist():
    raw = os.environ.get("BENCH_EGRESS_ALLOW", "")
    return [part for part in raw.replace(" ", ",").split(",") if part]


def _tunnel(client, host, port):
    """Shuttle bytes between ``client`` and a freshly opened upstream socket."""
    upstream = socket.create_connection((host, port), timeout=10)
    upstream.setblocking(False)
    client.setblocking(False)
    sockets = [client, upstream]
    try:
        while True:
            readable, _, errored = select.select(sockets, [], sockets, IDLE_TIMEOUT)
            if errored or not readable:
                return
            for source in readable:
                target = upstream if source is client else client
                try:
                    data = source.recv(CHUNK)
                except (BlockingIOError, InterruptedError):
                    continue
                if not data:
                    return
                target.sendall(data)
    finally:
        upstream.close()


class EgressHandler(BaseHTTPRequestHandler):
    """CONNECT tunnel plus absolute-URI forwarding, both allowlisted."""

    protocol_version = "HTTP/1.1"

    def _deny(self, host, reason):
        sys.stderr.write("egress denied: %s (%s)\n" % (host or "<none>", reason))
        body = json.dumps({"error": "egress denied", "host": host, "reason": reason}).encode()
        self.send_response(403)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_CONNECT(self):
        host, _, port = self.path.partition(":")
        try:
            port = int(port or 443)
        except ValueError:
            return self._deny(self.path, "bad port")
        if not host_allowed(host, self.allowlist):
            return self._deny(host, "host not in BENCH_EGRESS_ALLOW")
        if not port_allowed(host, port, self.allowlist):
            return self._deny(host, "port %d not allowed for this host" % port)
        try:
            upstream = socket.create_connection((host, port), timeout=10)
        except OSError as exc:
            return self._deny(host, "connect failed: %s" % exc)
        upstream.close()
        self.send_response(200, "Connection Established")
        self.end_headers()
        _tunnel(self.connection, host, port)

    def do_GET(self):
        self._forward()

    def do_POST(self):
        self._forward()

    def _forward(self):
        parts = urlsplit(self.path)
        if not parts.hostname:
            return self._deny(self.path, "not an absolute proxy URI")
        if not host_allowed(parts.hostname, self.allowlist):
            return self._deny(parts.hostname, "host not in BENCH_EGRESS_ALLOW")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        if not port_allowed(parts.hostname, port, self.allowlist):
            return self._deny(parts.hostname, "port %d not allowed for this host" % port)
        if parts.scheme == "https":
            # HTTPS through an absolute-URI proxy request would need TLS
            # termination here. Agents use CONNECT for that; refuse rather than
            # silently downgrade to plaintext.
            return self._deny(parts.hostname, "use CONNECT for https")
        self._relay_http(parts)

    def _relay_http(self, parts):
        """Forward one plain-HTTP request to an allowlisted host and relay the reply.

        Plain HTTP matters here because mesh model endpoints are served over
        plaintext HTTP on the private WireGuard network (e.g.
        ``http://192.0.2.102:8002/v1``). Without this the agent could reach its
        model only over TLS, which the mesh does not offer.
        """
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else None
        target = parts.path or "/"
        if parts.query:
            target += "?" + parts.query
        connection = http.client.HTTPConnection(parts.hostname,
                                                parts.port or 80, timeout=REQUEST_TIMEOUT)
        try:
            connection.putrequest(self.command, target)
            # Hop-by-hop headers must not be forwarded; everything else is the
            # caller's business. Content-Length is dropped here and re-emitted
            # below: forwarding it *and* adding one produced a duplicate header,
            # which the model server rejected with 400 Bad Request.
            for key, value in self.headers.items():
                if key.lower() in ("proxy-connection", "connection", "host",
                                   "proxy-authorization", "content-length"):
                    continue
                connection.putheader(key, value)
            connection.putheader("Host", parts.netloc)
            if body is not None:
                connection.putheader("Content-Length", str(len(body)))
            connection.endheaders(body)
            response = connection.getresponse()
            payload = response.read()
            self.send_response(response.status, response.reason)
            for key, value in response.getheaders():
                if key.lower() in ("transfer-encoding", "connection", "content-length"):
                    continue
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        except OSError as exc:
            self._deny(parts.hostname, "upstream failed: %s" % exc)
        finally:
            connection.close()

    def log_message(self, format, *args):
        sys.stderr.write("egress %s %s\n" % (self.address_string(), format % args))


def handler(allowlist):
    class Bound(EgressHandler):
        pass

    Bound.allowlist = allowlist
    return Bound


def main():
    allowlist = _allowlist()
    if not allowlist:
        # Fail closed: an empty allowlist means every request is denied, which
        # would look like a broken network to the agent. Say so at startup.
        sys.stderr.write("warning: BENCH_EGRESS_ALLOW is empty; all egress will be denied\n")
    address = os.environ.get("BENCH_EGRESS_ADDR", "0.0.0.0:8888")
    host, _, port = address.rpartition(":")
    server = ThreadingHTTPServer((host or "0.0.0.0", int(port)), handler(allowlist))
    sys.stderr.write("egress proxy on %s allowing %s\n" % (address, ", ".join(allowlist) or "<nothing>"))
    server.serve_forever()


if __name__ == "__main__":
    main()
