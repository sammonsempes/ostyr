#!/usr/bin/env python3
"""Measuring forward proxy for rd-build-win-probe.sh: CONNECT tunnels and plain HTTP, one TSV line per connection (kind, host, port, up, down)."""
import asyncio
import sys
import time
from urllib.parse import urlsplit

HEAD_LIMIT = 65536
HTTP_PORT = 80
CHUNK = 65536
CONNECT_TIMEOUT_SECONDS = 30


async def pipe(reader, writer, counter, slot):
    while True:
        data = await reader.read(CHUNK)
        if not data:
            break
        counter[slot] += len(data)
        writer.write(data)
        await writer.drain()
    writer.close()


async def handle(client_reader, client_writer, log):
    counter = [0, 0]
    kind, host, port = "bad", "-", 0
    try:
        head = await client_reader.readuntil(b"\r\n\r\n")
        request_line, _, rest = head.partition(b"\r\n")
        method, target, version = request_line.decode("latin-1").split(" ", 2)
        if method == "CONNECT":
            kind = "tls"
            host, _, port_text = target.rpartition(":")
            port = int(port_text)
            upstream = await asyncio.wait_for(asyncio.open_connection(host, port), CONNECT_TIMEOUT_SECONDS)
            client_writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await client_writer.drain()
            initial = b""
        else:
            kind = "plain"
            parts = urlsplit(target)
            host, port = parts.hostname, parts.port or HTTP_PORT
            path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
            upstream = await asyncio.wait_for(asyncio.open_connection(host, port), CONNECT_TIMEOUT_SECONDS)
            initial = f"{method} {path} {version}\r\n".encode("latin-1") + rest
            counter[0] += len(initial)
        upstream_reader, upstream_writer = upstream
        if initial:
            upstream_writer.write(initial)
            await upstream_writer.drain()
        await asyncio.gather(
            pipe(client_reader, upstream_writer, counter, 0),
            pipe(upstream_reader, client_writer, counter, 1),
        )
    except (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, ValueError) as error:
        kind = kind + "-error"
        log.write(f"# {kind} {host} {type(error).__name__}\n")
    finally:
        client_writer.close()
        log.write(f"{kind}\t{host}\t{port}\t{counter[0]}\t{counter[1]}\n")
        log.flush()


async def main(address, port, log_path):
    with open(log_path, "a", buffering=1) as log:
        server = await asyncio.start_server(lambda r, w: handle(r, w, log), address, port, limit=HEAD_LIMIT)
        log.write(f"# started {time.strftime('%Y-%m-%dT%H:%M:%S')}\n")
        async with server:
            await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1], int(sys.argv[2]), sys.argv[3]))
