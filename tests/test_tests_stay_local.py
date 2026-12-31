"""The guard in conftest.py that keeps the suite from scanning anyone."""

import asyncio
import errno
import socket

import httpx
import pytest


@pytest.mark.parametrize("host", ["example.com", "192.0.2.1", "10.0.0.5", "2001:db8::1"])
async def test_no_connection_leaves_this_machine(host):
    with pytest.raises(OSError, match="blocked in tests"):
        await asyncio.open_connection(host, 80)
    with pytest.raises(OSError, match="blocked in tests"):
        socket.create_connection((host, 80), timeout=5)
    url = f"http://[{host}]/" if ":" in host else f"http://{host}/"
    async with httpx.AsyncClient(timeout=5) as client:
        with pytest.raises(httpx.ConnectError):
            await client.get(url)


def test_other_ways_out_are_closed_too():
    with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
        assert tcp.connect_ex(("192.0.2.1", 80)) == errno.ENETUNREACH
        with pytest.raises(OSError, match="blocked in tests"):
            udp.sendto(b"x", ("192.0.2.1", 53))


async def test_this_machine_is_still_reachable():
    server = await asyncio.start_server(lambda reader, writer: writer.close(), "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    for host in ("127.0.0.1", "localhost"):
        reader, writer = await asyncio.open_connection(host, port, family=socket.AF_INET)
        assert await reader.read() == b""
        writer.close()
    server.close()
