"""What the emulated panel knows: objects, identify replies and stored events."""

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from .protocol import CMD_IDENTIFY, build_frame

OBJ_ZONE = 0x0001
OBJ_PGM = 0x0005
OBJ_USER = 0x0007
OBJ_SETTINGS = 0x0017
OBJ_INSTALLER = 0x0019
OBJ_AREA = 0x001A
OBJ_SYSTEM = 0x001C
OBJ_ZONE_STATUS = 0x001E
OBJ_CLOCK = 0x0024
OBJ_PARTITION_STATUS = 0x0025
ZONE_COUNT = 64
EVENT_LEN = 36

# Identify replies as captured, with a made-up panel serial (01020304)
IDENTIFY_INFO = bytes.fromhex(
    "b100640000000000" "01020304"
    "02070301250300000002" "05c80157280111205" "93f" "02000100" "4d47363235300"
    "10a020212" "00ca64a64b2001"
)
IDENTIFY_LIST = bytes.fromhex(
    "00000100020005000700080009000a000f001700"
    "180019001a00200021002200230024" "00"
)


def _label(text: str) -> bytes:
    return text.encode().ljust(16, b" ")


def _synthetic_identify() -> dict[int, bytes]:
    return {
        1: build_frame(CMD_IDENTIFY, 1, IDENTIFY_INFO),
        2: build_frame(CMD_IDENTIFY, 2, IDENTIFY_LIST),
    }


@dataclass
class PanelState:
    """objects: {object: {index: {field: value}}}, events: {number: 36 bytes}."""

    objects: dict[int, dict[int, dict[int, bytes]]] = field(default_factory=dict)
    identify: dict[int, bytes] = field(default_factory=dict)
    events: dict[int, bytes] = field(default_factory=dict)
    log_id: bytes = b""  # event log op 02 reply record

    def get(self, obj: int, index: int, fid: int) -> bytes | None:
        return self.objects.get(obj, {}).get(index, {}).get(fid)

    def set(self, obj: int, index: int, fid: int, value: bytes) -> None:
        self.objects.setdefault(obj, {}).setdefault(index, {})[fid] = bytes(value)

    @property
    def panel_serial(self) -> bytes:
        return self.identify[1][16:20]

    def to_json(self) -> dict:
        return {
            "objects": {
                f"0x{obj:04x}": {
                    str(index): {str(fid): v.hex() for fid, v in sorted(fields.items())}
                    for index, fields in sorted(indexes.items())
                }
                for obj, indexes in sorted(self.objects.items())
            },
            "identify": {str(k): v.hex() for k, v in sorted(self.identify.items())},
            "events": {str(k): v.hex() for k, v in sorted(self.events.items())},
            "log_id": self.log_id.hex(),
        }

    @classmethod
    def from_json(cls, data: dict) -> "PanelState":
        return cls(
            objects={
                int(obj, 16): {
                    int(index): {int(fid): bytes.fromhex(v) for fid, v in fields.items()}
                    for index, fields in indexes.items()
                }
                for obj, indexes in data["objects"].items()
            },
            identify={int(k): bytes.fromhex(v) for k, v in data["identify"].items()},
            events={int(k): bytes.fromhex(v) for k, v in data["events"].items()},
            log_id=bytes.fromhex(data.get("log_id", "")),
        )

    def save(self, path: str | Path) -> None:
        """Owner-only: the state can hold user codes and the PC password."""
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self.to_json(), f, indent=1)

    @classmethod
    def load(cls, path: str | Path) -> "PanelState":
        with open(path) as f:
            return cls.from_json(json.load(f))


def demo_state(password: str = "admin") -> PanelState:
    """A made-up panel, for use without captures: no real data."""
    state = PanelState(identify=_synthetic_identify())
    names = {
        1: ("ENTRY", 1),
        2: ("WINDOW KITCHEN", 8),
        3: ("DOOR LIVING", 8),
        4: ("WINDOW BEDROOM", 9),
        5: ("MOTION HALL", 10),
    }
    for index in range(1, ZONE_COUNT + 1):
        label, definition = names.get(index, (f"Zone {index}", 0))
        device = b"\x10\x20" if definition else bytes(2)
        state.set(
            OBJ_ZONE, index, 0, device + bytes([definition, 1, 0x87, index - 1 & 1])
        )
        state.set(OBJ_ZONE, index, 1, _label(label))
        for fid in range(2, 6):
            state.set(OBJ_ZONE, index, fid, b"\xff")
        state.set(OBJ_ZONE, index, 6, b"\x0a")
    for index in range(1, 17):
        label = "System Master" if index == 1 else f"User {index:02d}"
        state.set(OBJ_USER, index, 1, _label(label))
        state.set(OBJ_USER, index, 4, bytes(4))
    for obj, count, name in ((0x09, 4, "Keypad"), (0x0B, 4, "Repeater"), (0x0D, 4, "Siren")):
        size = {0x09: 6, 0x0B: 14, 0x0D: 4}[obj]
        for index in range(1, count + 1):
            state.set(obj, index, 0, bytes(size))
            state.set(obj, index, 1, _label(f"{name} {index}"))
    for index, delay in ((1, 30), (2, 60)):
        state.set(OBJ_AREA, index, 0, b"\x80")
        state.set(OBJ_AREA, index, 1, bytes([delay, 3, 0, 0, 0]))
        state.set(OBJ_AREA, index, 2, _label(f"Area {index}"))
        state.set(OBJ_AREA, index, 3, bytes(2))
    for index in range(1, 9):
        state.set(OBJ_PGM, index, 0, bytes(26))
        state.set(OBJ_PGM, index, 1, _label(f"Output {index:02d}"))
    # [2000] onwards, one byte per section: 0x55 has option 7 on (two areas)
    state.set(OBJ_SETTINGS, 1, 1, bytes.fromhex("558712fe202020081000"))
    pw = password.encode()[:16].ljust(16, b" ")
    state.set(OBJ_INSTALLER, 1, 3, pw + pw)
    state.set(OBJ_SYSTEM, 1, 0, bytes(29))
    state.set(OBJ_SYSTEM, 1, 1, bytes(8))
    state.set(OBJ_CLOCK, 1, 0, bytes(9))
    state.set(OBJ_CLOCK, 1, 2, bytes([0x48, 0xAA, 0x0C]))
    state.set(OBJ_CLOCK, 1, 3, b"\x00")
    return state
