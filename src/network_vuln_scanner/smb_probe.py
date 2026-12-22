"""Safe SMB dialect negotiation probe.

Sends only protocol-negotiation requests (no authentication attempts, no
share enumeration) to learn whether SMBv1 is enabled and whether SMB2+
signing is required.
"""

import socket
import struct

_DIALECT_NAMES = {
    0x0202: "SMB 2.0.2",
    0x0210: "SMB 2.1",
    0x0300: "SMB 3.0",
    0x0302: "SMB 3.0.2",
    0x0311: "SMB 3.1.1",
}


def _netbios_frame(payload: bytes) -> bytes:
    return b"\x00" + len(payload).to_bytes(3, "big") + payload


def build_smb1_negotiate() -> bytes:
    dialects = b"\x02NT LM 0.12\x00\x02SMB 2.002\x00\x02SMB 2.???\x00"
    header = (
        b"\xffSMB"          # protocol
        b"\x72"             # negotiate command
        b"\x00\x00\x00\x00"  # status
        b"\x18"             # flags
        b"\x53\xc8"         # flags2
        b"\x00\x00"         # pid high
        b"\x00\x00\x00\x00\x00\x00\x00\x00"  # signature
        b"\x00\x00"         # reserved
        b"\x00\x00"         # tid
        b"\x00\x00"         # pid
        b"\x00\x00"         # uid
        b"\x00\x00"         # mid
    )
    body = b"\x00" + struct.pack("<H", len(dialects)) + dialects
    return _netbios_frame(header + body)


def parse_smb1_response(data: bytes) -> dict:
    """Return {'smb1': bool} from a negotiate response (NetBIOS framed)."""
    payload = data[4:] if len(data) > 4 and data[0] == 0 else data
    if len(payload) < 39 or payload[:4] != b"\xffSMB":
        return {"smb1": False}
    # Word count at offset 32; dialect index is the first parameter word.
    if payload[32] == 0:
        return {"smb1": False}
    dialect_index = struct.unpack("<H", payload[33:35])[0]
    # Index 0 == "NT LM 0.12" (SMBv1) was selected.
    return {"smb1": dialect_index == 0, "dialect_index": dialect_index}


def build_smb2_negotiate() -> bytes:
    dialects = [0x0202, 0x0210, 0x0300, 0x0302, 0x0311]
    header = (
        b"\xfeSMB"
        + struct.pack("<H", 64)      # structure size
        + struct.pack("<H", 0)       # credit charge
        + struct.pack("<I", 0)       # status
        + struct.pack("<H", 0)       # command: negotiate
        + struct.pack("<H", 1)       # credits requested
        + struct.pack("<I", 0)       # flags
        + struct.pack("<I", 0)       # next command
        + struct.pack("<Q", 0)       # message id
        + struct.pack("<I", 0)       # reserved / process id
        + struct.pack("<I", 0)       # tree id
        + struct.pack("<Q", 0)       # session id
        + b"\x00" * 16  # signature
    )
    body = (
        struct.pack("<H", 36)                    # structure size
        + struct.pack("<H", len(dialects))       # dialect count
        + struct.pack("<H", 0x0001)              # security mode: signing enabled
        + struct.pack("<H", 0)                   # reserved
        + struct.pack("<I", 0)                   # capabilities
        + b"\x00" * 16                           # client guid
        + struct.pack("<I", 0)                   # negotiate context offset
        + struct.pack("<H", 0)                   # negotiate context count
        + struct.pack("<H", 0)                   # reserved
        + b"".join(struct.pack("<H", d) for d in dialects)
    )
    return _netbios_frame(header + body)


def parse_smb2_response(data: bytes) -> dict:
    payload = data[4:] if len(data) > 4 and data[0] == 0 else data
    if len(payload) < 64 + 6 or payload[:4] != b"\xfeSMB":
        return {}
    body = payload[64:]
    _structure_size, security_mode, dialect = struct.unpack("<HHH", body[:6])
    return {
        "dialect": _DIALECT_NAMES.get(dialect, f"0x{dialect:04x}"),
        "signing_enabled": bool(security_mode & 0x0001),
        "signing_required": bool(security_mode & 0x0002),
    }


def _exchange(ip: str, port: int, request: bytes, timeout: float) -> bytes:
    with socket.create_connection((ip, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(request)
        data = b""
        while len(data) < 4096:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
            if len(data) >= 4:
                expected = 4 + int.from_bytes(data[1:4], "big")
                if len(data) >= expected:
                    break
        return data


def probe_smb(ip: str, port: int = 445, timeout: float = 2.0) -> dict:
    """Negotiate-only SMB probe. Returns {} if the service does not answer."""
    details: dict = {}
    try:
        details.update(parse_smb1_response(_exchange(ip, port, build_smb1_negotiate(), timeout)))
    except OSError:
        pass
    try:
        details.update(parse_smb2_response(_exchange(ip, port, build_smb2_negotiate(), timeout)))
    except OSError:
        pass
    return details
