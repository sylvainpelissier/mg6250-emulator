"""WinLoad PID0004 framing and the Paradox AES, as documented in docs/protocol.md.

frame  = DE | command (LE16) | length (LE16) | len A | len B | session id |
         payload | CRC16-MODBUS (LE). Length counts the whole frame.
data   = mode | AES(header) | has data | pad count | AES(data)
header = tid (LE16) | fragment (LE16) | kind | service | 00 | selector | mode | pad
"""

from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

SOF = 0xDE
HEADER_LEN = 7
MAX_FRAME = 4096

CMD_IDENTIFY = 0x00
CMD_LOGIN = 0x01  # session id 02: login, 01: logout
CMD_DATA = 0x24
# Not a frame: the old protocol's 37-byte identify, which PAI starts with and the
# panel answers in plaintext. BabyWare never sends it.
CMD_LEGACY_IDENTIFY = -1
LEGACY_IDENTIFY = 0x72
LEGACY_LEN = 37

SESSION_LOGIN = 0x02
SESSION_LOGOUT = 0x01

KIND_DATA = 0x40
KIND_ACK = 0x80
KIND_ACK_DUPLICATE = 0x88  # BabyWare's answer to a reply sent twice
LAST_FRAGMENT = 0x8000

SERVICE_OBJECTS = 0x17
SERVICE_CONTROL = 0x18
SERVICE_PROGRAMMING = 0x1A
SERVICE_EVENT_LOG = 0x22

PAD = 0xEE
BLOCK = 16
# Longest frame seen is 253 bytes: 29 of framing and 14 AES blocks
MAX_FRAGMENT_DATA = 14 * BLOCK


def crc16(data: bytes) -> int:
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc


def _transpose(data: bytes) -> bytes:
    """Paradox keeps the AES state by rows."""
    return b"".join(
        data[offset + row : offset + BLOCK : 4]
        for offset in range(0, len(data), BLOCK)
        for row in range(4)
    )


def _cipher(key: bytes) -> Cipher:
    return Cipher(algorithms.AES(pad_key(key)), modes.ECB())


def pad_key(key: bytes) -> bytes:
    return bytes(key[:32]).ljust(32, bytes([PAD]))


def encrypt(data: bytes, key: bytes) -> bytes:
    data = bytes(data) + bytes([PAD]) * (-len(data) % BLOCK)
    encryptor = _cipher(key).encryptor()
    return _transpose(encryptor.update(_transpose(data)) + encryptor.finalize())


def decrypt(data: bytes, key: bytes) -> bytes:
    decryptor = _cipher(key).decryptor()
    return _transpose(decryptor.update(_transpose(bytes(data))) + decryptor.finalize())


def credential(password: bytes) -> bytes:
    """What the login carries: the padded PC password encrypted with itself."""
    return encrypt(pad_key(password), password)


def build_frame(command: int, session_id: int, payload: bytes = b"") -> bytes:
    length = HEADER_LEN + 1 + len(payload) + 2
    head = (
        bytes([SOF])
        + command.to_bytes(2, "little")
        + length.to_bytes(2, "little")
        + b"\x00\x00"
        + bytes([session_id])
        + payload
    )
    return head + crc16(head).to_bytes(2, "little")


@dataclass
class Frame:
    command: int
    session_id: int
    payload: bytes
    raw: bytes


def parse_frame(raw: bytes) -> Frame:
    len_a, len_b = raw[5], raw[6]
    body = HEADER_LEN + len_a + len_b
    return Frame(
        command=int.from_bytes(raw[1:3], "little"),
        session_id=raw[body],
        payload=raw[body + 1 : -2],
        raw=raw,
    )


class Framer:
    """Splits a byte stream into frames that pass the CRC, resynchronising on DE."""

    def __init__(self):
        self.buffer = b""

    def feed(self, data: bytes) -> list[Frame]:
        self.buffer += data
        frames = []
        while True:
            if self.buffer[:1] == bytes([LEGACY_IDENTIFY]):
                if len(self.buffer) < LEGACY_LEN:
                    return frames
                raw = self.buffer[:LEGACY_LEN]
                self.buffer = self.buffer[1:]
                if sum(raw[:-1]) & 0xFF == raw[-1]:
                    frames.append(Frame(CMD_LEGACY_IDENTIFY, 0, b"", raw))
                    self.buffer = self.buffer[LEGACY_LEN - 1 :]
                continue
            start = self.buffer.find(bytes([SOF]))
            if start < 0:
                self.buffer = b""
                return frames
            self.buffer = self.buffer[start:]
            if len(self.buffer) < 5:
                return frames
            length = int.from_bytes(self.buffer[3:5], "little")
            if HEADER_LEN + 3 <= length <= MAX_FRAME:
                if len(self.buffer) < length:
                    return frames
                raw = self.buffer[:length]
                crc = int.from_bytes(raw[-2:], "little")
                if crc16(raw[:-2]) == crc:
                    frames.append(parse_frame(raw))
                    self.buffer = self.buffer[length:]
                    continue
            self.buffer = self.buffer[1:]


@dataclass
class DataHeader:
    tid: int
    fragment: int
    kind: int
    service: int
    selector: int
    mode: int

    def build(self, filler: int = 0) -> bytes:
        return (
            self.tid.to_bytes(2, "little")
            + self.fragment.to_bytes(2, "little")
            + bytes([self.kind, self.service, 0, self.selector, self.mode])
            + bytes([filler]) * 7
        )

    @classmethod
    def parse(cls, data: bytes) -> "DataHeader":
        return cls(
            # 16-bit: BabyWare and PAI follow tid 255 with 00 01, not 00
            tid=int.from_bytes(data[0:2], "little"),
            fragment=int.from_bytes(data[2:4], "little"),
            kind=data[4],
            service=data[5],
            selector=data[7],
            mode=data[8],
        )


def build_data_frame(header: DataHeader, key: bytes, data: bytes | None = None) -> bytes:
    """A 0x24 frame as the panel sends it: an ack when data is None.

    The panel's pad count is one more than the 0xEE bytes it sends.
    """
    payload = bytes([header.mode]) + encrypt(header.build(), key)
    if data is None:
        payload += b"\x00"
    else:
        pad = -len(data) % BLOCK
        payload += bytes([1, pad + 1 if pad else 0]) + encrypt(data, key)
    return build_frame(CMD_DATA, header.selector, payload)


def parse_data_payload(payload: bytes, key: bytes) -> tuple[DataHeader, bytes | None]:
    """(header, data) of a 0x24 payload; data is None for an ack."""
    body = payload[1:]
    header = DataHeader.parse(decrypt(body[:BLOCK], key))
    if len(body) <= BLOCK + 2 or not body[BLOCK]:
        return header, None
    encrypted = body[BLOCK + 2 :]
    return header, decrypt(encrypted[: len(encrypted) // BLOCK * BLOCK], key)


def split_records(data: bytes) -> list[bytes]:
    """op | len | ... records, up to the padding."""
    records = []
    i = 0
    while i + 2 <= len(data) and data[i] != PAD and data[i + 1] >= 2:
        length = data[i + 1]
        if i + length > len(data):  # the padding can start with a 00 byte
            break
        records.append(data[i : i + length])
        i += length
    return records


def parse_read_fields(record: bytes) -> dict[int, bytes]:
    """Fields of a read reply: 2 status, then field | status | len (BE16) | value."""
    fields = {}
    i = 8
    while i + 4 <= len(record):
        size = int.from_bytes(record[i + 2 : i + 4], "big")
        fields[record[i]] = record[i + 4 : i + 4 + size]
        i += 4 + size
    return fields
