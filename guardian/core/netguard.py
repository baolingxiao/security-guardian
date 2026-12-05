"""In-process network guard.

Static audit modes call `deny_network()` before reading any target file. Any
attempt by Guardian code (or a library it imports) to open an outbound
connection then raises NetworkDenied. This is a defence-in-depth layer; the
primary isolation for third-party tools is the OS-level network namespace in
sandbox.py.

Website mode uses `allow_only(hosts)` which restricts connections to the
authorised target hosts.
"""
from __future__ import annotations

import socket
import threading

_lock = threading.Lock()
_orig_connect = socket.socket.connect
_orig_connect_ex = socket.socket.connect_ex
_orig_create_connection = socket.create_connection
_orig_getaddrinfo = socket.getaddrinfo
_orig_sendto = socket.socket.sendto
_orig_sendmsg = getattr(socket.socket, "sendmsg", None)
_orig_ghbn = socket.gethostbyname
_orig_ghbn_ex = socket.gethostbyname_ex
_orig_gni = socket.getnameinfo
_orig_ghba = socket.gethostbyaddr
_allowed: set[str] | None = None  # None => guard inactive
_attempts: list[str] = []


class NetworkDenied(PermissionError):
    pass


def _host_of(address) -> str:
    if isinstance(address, tuple) and address:
        return str(address[0])
    return str(address)


def _check(host: str) -> None:
    if _allowed is None:
        return
    if isinstance(host, bytes):
        host = host.decode()
    h = host.lower().strip("[]")
    if h in _allowed:
        return
    _attempts.append(h)
    raise NetworkDenied(f"security-guardian network policy blocked connection to {h!r}")


def _guarded_connect(self, address):
    if self.family in (socket.AF_INET, socket.AF_INET6):
        _check(_host_of(address))
    return _orig_connect(self, address)


def _guarded_connect_ex(self, address):
    if self.family in (socket.AF_INET, socket.AF_INET6):
        _check(_host_of(address))
    return _orig_connect_ex(self, address)


def _guarded_getaddrinfo(host, *a, **kw):
    if host is not None:
        _check(host if isinstance(host, str) else host.decode())
    return _orig_getaddrinfo(host, *a, **kw)


def _guarded_sendto(self, data, *args):
    if self.family in (socket.AF_INET, socket.AF_INET6) and args:
        _check(_host_of(args[-1]))
    return _orig_sendto(self, data, *args)


def _guarded_sendmsg(self, buffers, ancdata=(), flags=0, address=None):
    if self.family in (socket.AF_INET, socket.AF_INET6) and address is not None:
        _check(_host_of(address))
    return _orig_sendmsg(self, buffers, ancdata, flags, address) if address is not None else _orig_sendmsg(self, buffers, ancdata, flags)


def _guarded_ghbn(host):
    _check(host)
    return _orig_ghbn(host)


def _guarded_ghbn_ex(host):
    _check(host)
    return _orig_ghbn_ex(host)


def _guarded_gni(sockaddr, flags):
    _check(_host_of(sockaddr))
    return _orig_gni(sockaddr, flags)


def _guarded_ghba(host):
    _check(host)
    return _orig_ghba(host)


def _install() -> None:
    socket.getnameinfo = _guarded_gni  # type: ignore[assignment]
    socket.gethostbyaddr = _guarded_ghba  # type: ignore[assignment]
    socket.socket.sendto = _guarded_sendto  # type: ignore[method-assign]
    if _orig_sendmsg:
        socket.socket.sendmsg = _guarded_sendmsg  # type: ignore[method-assign]
    socket.gethostbyname = _guarded_ghbn  # type: ignore[assignment]
    socket.gethostbyname_ex = _guarded_ghbn_ex  # type: ignore[assignment]
    socket.socket.connect = _guarded_connect  # type: ignore[method-assign]
    socket.socket.connect_ex = _guarded_connect_ex  # type: ignore[method-assign]
    socket.getaddrinfo = _guarded_getaddrinfo  # type: ignore[assignment]


def deny_network() -> None:
    global _allowed
    with _lock:
        _allowed = set()
        _install()


def allow_only(hosts: set[str], resolved_ips: set[str] | None = None) -> None:
    global _allowed
    with _lock:
        _allowed = {h.lower() for h in hosts} | {i.lower() for i in (resolved_ips or set())}
        _install()


def reset() -> None:
    global _allowed
    with _lock:
        _allowed = None
        socket.socket.connect = _orig_connect  # type: ignore[method-assign]
        socket.socket.connect_ex = _orig_connect_ex  # type: ignore[method-assign]
        socket.getaddrinfo = _orig_getaddrinfo  # type: ignore[assignment]
        socket.socket.sendto = _orig_sendto  # type: ignore[method-assign]
        if _orig_sendmsg:
            socket.socket.sendmsg = _orig_sendmsg  # type: ignore[method-assign]
        socket.gethostbyname = _orig_ghbn  # type: ignore[assignment]
        socket.gethostbyname_ex = _orig_ghbn_ex  # type: ignore[assignment]
        socket.getnameinfo = _orig_gni  # type: ignore[assignment]
        socket.gethostbyaddr = _orig_ghba  # type: ignore[assignment]


def blocked_attempts() -> list[str]:
    return list(_attempts)


def is_active() -> bool:
    return _allowed is not None
