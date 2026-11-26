"""Builds the panel state from captures: USB (usbmon) or the TCP bridge.

Reads the frames with tshark, decrypts them with the PC password (or --key, for
captures without their login) and keeps the last value seen for everything the panel
sent. Captures are read oldest first.
"""

import argparse
import logging
import re
import subprocess
import sys
from pathlib import Path

from .protocol import (
    CMD_DATA,
    CMD_IDENTIFY,
    CMD_LOGIN,
    SERVICE_EVENT_LOG,
    SERVICE_OBJECTS,
    SESSION_LOGIN,
    Framer,
    parse_data_payload,
    pad_key,
    decrypt,
    PAD,
    split_records,
    parse_read_fields,
)
from .state import EVENT_LEN, PanelState

logger = logging.getLogger("mg6250.import")
BRIDGE_PORT = 6638
FROM_PANEL, TO_PANEL = 1, 0


def read_payloads(path: Path, port: int = BRIDGE_PORT):
    """(link, direction, bytes) of each USB or bridge packet, in capture order."""
    command = [
        "tshark",
        "-r",
        str(path),
        "--disable-protocol",
        "mg6xxx",
        "-Y",
        f"usb.capdata || (tcp.port=={port} && tcp.payload)",
        "-T",
        "fields",
        "-E",
        "separator=\t",
        "-e",
        "usb.bus_id",
        "-e",
        "usb.device_address",
        "-e",
        "usb.endpoint_address.direction",
        "-e",
        "usb.capdata",
        "-e",
        "tcp.srcport",
        "-e",
        "tcp.payload",
    ]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode:
        raise RuntimeError(f"tshark failed on {path}: {result.stderr.strip()}")
    for line in result.stdout.splitlines():
        bus, device, direction, capdata, srcport, payload = (line.split("\t") + [""] * 6)[:6]
        if capdata:
            yield f"usb {bus}.{device}", int(direction), bytes.fromhex(capdata)
        elif payload:
            side = FROM_PANEL if int(srcport or 0) == port else TO_PANEL
            yield "bridge", side, bytes.fromhex(payload)


class Importer:
    def __init__(self, password: str, keys: list[bytes] | None = None):
        self.password = password.encode()
        self.keys = list(keys or [])
        self.state = PanelState()
        self.fragments = 0

    def _session_key(self, payload: bytes, session_id: int, link_key: bytes | None):
        """The key that decrypts this frame's header to its own session id."""
        for key in ([link_key] if link_key else []) + self.keys:
            header = decrypt(payload[1:17], key)
            if header[7] == session_id and header[8] == payload[0]:
                return key
        return None

    def read_file(self, path: Path, port: int = BRIDGE_PORT) -> None:
        framers: dict[tuple, Framer] = {}
        link_keys: dict[str, bytes] = {}
        for link, direction, data in read_payloads(path, port):
            framer = framers.setdefault((link, direction), Framer())
            for frame in framer.feed(data):
                if direction != FROM_PANEL:
                    continue
                if frame.command == CMD_IDENTIFY:
                    self.state.identify[frame.session_id] = frame.raw
                elif frame.command == CMD_LOGIN and frame.session_id == SESSION_LOGIN:
                    key = self._login_key(frame.payload)
                    if key:
                        link_keys[link] = key
                        # A session can go on in the next capture, without login
                        if key not in self.keys:
                            self.keys.append(key)
                elif frame.command == CMD_DATA and len(frame.payload) > 17:
                    key = self._session_key(frame.payload, frame.session_id, link_keys.get(link))
                    if key:
                        link_keys[link] = key
                        self._data(frame.payload, key)

    def _login_key(self, payload: bytes) -> bytes | None:
        if len(payload) < 33 or payload[0] != 0:
            return None
        data = payload[1:]
        data += bytes([PAD]) * (-len(data) % 16)
        plain = decrypt(data, self.password)
        return plain[2:18]

    def _data(self, payload: bytes, key: bytes) -> None:
        header, data = parse_data_payload(payload, key)
        if data is None:
            return
        self.fragments += 1
        if header.service == SERVICE_OBJECTS:
            for record in split_records(data):
                if record[0] == 0 and len(record) >= 8:
                    obj = int.from_bytes(record[2:4], "big")
                    index = int.from_bytes(record[4:6], "big")
                    for fid, value in parse_read_fields(record).items():
                        self.state.set(obj, index, fid, value)
        elif header.service == SERVICE_EVENT_LOG:
            for record in split_records(data):
                if record[0] == 0x02:
                    self.state.log_id = record
                elif record[0] == 0x00 and len(record) > 19:
                    body = record[19:]
                    for i in range(0, len(body) - EVENT_LEN + 1, EVENT_LEN):
                        event = body[i : i + EVENT_LEN]
                        self.state.events[int.from_bytes(event[:4], "little")] = event


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("captures", nargs="+", type=Path, help="pcapng files, in any order")
    parser.add_argument("-o", "--output", type=Path, default=Path("panel-state.json"))
    parser.add_argument("--password", default="admin", help="PC password (default: admin)")
    parser.add_argument(
        "--key", action="append", default=[], help="session key in hex, for a capture without login"
    )
    parser.add_argument("--port", type=int, default=BRIDGE_PORT, help="bridge TCP port")
    args = parser.parse_args(argv)

    importer = Importer(args.password, [bytes.fromhex(k) for k in args.key])
    captures = sorted(args.captures, key=lambda p: p.stat().st_mtime)
    for path in captures:
        before = importer.fragments
        # A session key in the capture's file name is used too
        for found in re.findall(r"[0-9a-f]{32}", path.name):
            if bytes.fromhex(found) not in importer.keys:
                importer.keys.append(bytes.fromhex(found))
        importer.read_file(path, args.port)
        print(f"{path.name}: {importer.fragments - before} data fragments")
    state = importer.state
    if not state.identify or 1 not in state.identify:
        sys.exit("No identify reply found: the state needs one capture with a connection.")
    state.save(args.output)
    objects = sorted(state.objects)
    print(
        f"\nWrote {args.output} (owner-only: it holds your codes and PC password)\n"
        f"  panel serial {state.panel_serial.hex()}, "
        f"{sum(len(v) for v in state.objects.values())} object entries in {len(objects)} objects, "
        f"{len(state.events)} events"
    )


if __name__ == "__main__":
    main()
