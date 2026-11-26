"""The emulated panel: answers frames and keeps the alarm state.

No I/O here: frames come in through receive(), go out through the `send` callback,
and tick() drives the timers, so that tests can run it without a clock or a port.
"""

import datetime
import logging
import os
import time
from dataclasses import dataclass, field

from .protocol import (
    CMD_LEGACY_IDENTIFY,
    CMD_IDENTIFY,
    CMD_DATA,
    CMD_LOGIN,
    KIND_ACK,
    KIND_ACK_DUPLICATE,
    KIND_DATA,
    LAST_FRAGMENT,
    MAX_FRAGMENT_DATA,
    PAD,
    SERVICE_CONTROL,
    SERVICE_EVENT_LOG,
    SERVICE_OBJECTS,
    SERVICE_PROGRAMMING,
    SESSION_LOGIN,
    SESSION_LOGOUT,
    BLOCK,
    DataHeader,
    Frame,
    build_data_frame,
    build_frame,
    credential,
    encrypt,
    pad_key,
    parse_data_payload,
    split_records,
)
from .troubles import (
    BY_NAME,
    EV_TROUBLE,
    EV_TROUBLE_RESTORE,
    EV_ZONE_LOW_BATTERY,
    EV_ZONE_LOW_BATTERY_RESTORE,
    EV_ZONE_TAMPER,
    EV_ZONE_TAMPER_RESTORE,
    OBJ_TROUBLES,
    TROUBLES,
    TROUBLES_FIELD,
    TROUBLES_INDEX,
    TROUBLES_LEN,
    ZONE_LOW_BATTERY,
    ZONE_TAMPER,
)
from .state import (
    EVENT_LEN,
    OBJ_AREA,
    OBJ_CLOCK,
    OBJ_INSTALLER,
    OBJ_PARTITION_STATUS,
    OBJ_SYSTEM,
    OBJ_ZONE,
    OBJ_ZONE_STATUS,
    ZONE_COUNT,
    PanelState,
)

logger = logging.getLogger("mg6250")

# login status bytes
LOGIN_OK = 0x00
LOGIN_BUSY = 0x05
LOGIN_UNKNOWN_USER = 0x83
LOGIN_BAD_CREDENTIAL = 0x84

OP_READ = 0x00
OP_WRITE = 0x01
OP_SET_TIME = 0x05

# partition status, first byte: arm mode | armed | alarm
MODE_STAY, MODE_SLEEP, MODE_FULL = 1, 2, 3
ARMED = 0x04
ALARM = 0x70
ALARM_MEMORY = 0x02  # second byte
FORCED = 0x10  # second byte: armed with an open zone
EXIT_DELAY = 0x01  # third byte
ALARM_THIRD = 0x40  # third byte

# zone status, first byte: 01 open, 04 in alarm, 20 bypassed
ZONE_OPEN = 0x01
ZONE_ALARM_OPEN = 0x04
ZONE_BYPASSED = 0x20
# zone status, second byte
ZONE_EXIT_DELAY = 0x04
ZONE_IN_ALARM = 0x10
ZONE_ALARM_MEMORY = 0x20

# control actions: first byte of the request is the target type
CONTROL_PARTITION, CONTROL_ZONE, CONTROL_PGM = 0x00, 0x01, 0x03
PGM_ACTIONS = {0x01: "off", 0x02: "on", 0x03: "release"}
ACTION_DISARM, ACTION_STAY, ACTION_SLEEP, ACTION_FULL = 0x10, 0x11, 0x12, 0x13
ACTION_MODES = {ACTION_STAY: MODE_STAY, ACTION_SLEEP: MODE_SLEEP, ACTION_FULL: MODE_FULL}
MODE_NAMES = {MODE_STAY: "stay", MODE_SLEEP: "sleep", MODE_FULL: "full"}

# saved event codes, see the programming guide's tables 11 and 12
EV_ARM_MODE = 6  # 3 stay, 4 sleep
EV_SPECIAL_ARM = 41  # 3 partial, 5 BabyWare
EV_DISARM_USER = 42
EV_SPECIAL_DISARM = 45  # 1 BabyWare, 2 after alarm, 3 cancelled
EV_ZONE_ALARM = 47
EV_ZONE_RESTORE = 49
EV_SPECIAL = 54  # 2 software log on, 3 log out
EVENT_LABEL_SYSTEM, EVENT_LABEL_ZONE, EVENT_LABEL_USER = 1, 2, 5
# Events whose minor is a zone or a user number (guide's tables 11 and 12). Label
# types of the other devices are not seen in captures: they go as system events.
ZONE_EVENTS = {0, 1, *range(16, 22), 24, 25, 28, 29, *range(46, 52), *range(57, 63)}
USER_EVENTS = {*range(7, 15), 26, 40, 42, 43, 44, 53}

# zone definitions (guide's table 4) armed by each mode; the others count as always
ZONE_FULL_ONLY = (3, 4, 7, 10)
ZONE_SLEEP_FULL = (6, 9, 27, 28)
EVENTS_PER_FRAGMENT = 5
ACK_RESEND = 2.0  # s, as the panel resends a reply when the ack is late
ACK_RESEND_TRIES = 3


@dataclass
class Partition:
    number: int
    mode: int = 0
    armed: bool = False
    forced: bool = False
    in_alarm: bool = False
    alarm_memory: bool = False
    exit_until: float | None = None

    @property
    def status(self) -> bytes:
        first = self.mode
        if self.armed:
            first |= ARMED
        third = 0
        if self.exit_until is not None:
            third |= EXIT_DELAY
        second = FORCED if self.forced else 0
        if self.in_alarm:
            first |= ALARM
            third |= ALARM_THIRD
        if self.alarm_memory:
            second |= ALARM_MEMORY
        return bytes([first, second, third, 0, 0, 0])


@dataclass
class Zone:
    open: bool = False
    in_alarm: bool = False
    alarm_memory: bool = False
    forced_open: bool = False  # open at arming: ignored until it closes
    tampered: bool = False
    low_battery: bool = False


@dataclass
class Outgoing:
    """Reply fragments waiting for the host's ack."""

    header: DataHeader
    fragments: list[bytes]
    index: int = 0
    sent_at: float = 0.0
    tries: int = 0


class Panel:
    def __init__(
        self,
        state: PanelState,
        password: str = "admin",
        username: str | None = None,
        strict_busy: bool = False,
        send=lambda data: None,
        clock=time.monotonic,
    ):
        self.state = state
        self.password = password.encode()
        self.username = username
        self.strict_busy = strict_busy
        self.send = send
        self.clock = clock
        self.selector = self.mode = None
        self.key = None
        self.counter = 0
        self.clock_offset = datetime.timedelta()
        self.partitions = {1: Partition(1), 2: Partition(2)}
        self.zones = {i: Zone() for i in range(1, ZONE_COUNT + 1)}
        self.bypassed = set()
        self.outputs: dict[int, str] = {}  # last command per PGM, state not decoded
        # Bytes forced over what is answered, to find what BabyWare shows for them:
        # {(obj, index, field): {offset: byte}}. Never saved in the state.
        self.overrides: dict[tuple[int, int, int], dict[int, int]] = {}
        # What the host read: {(obj, index, field): (count, clock of the last read)}
        self.reads: dict[tuple[int, int, int], tuple[int, float]] = {}
        # BabyWare runs transactions side by side: an object read can wait for an
        # event log read, so all of this is per transaction id.
        self._outgoing: dict[int, Outgoing] = {}
        self._reply_fragment: dict[int, int] = {}
        self._last_request: dict[int, tuple] = {}
        self._next_event = max(state.events, default=0) + 1

    # -- frames ----------------------------------------------------------------
    def receive(self, frame: Frame) -> None:
        if frame.command == CMD_LEGACY_IDENTIFY:
            logger.debug("legacy identify")
            self.send(legacy_identify_reply(self.state.panel_serial))
        elif frame.command == CMD_IDENTIFY:
            reply = self.state.identify.get(frame.session_id)
            if reply is None:
                logger.warning("identify with unknown session %d", frame.session_id)
            else:
                logger.debug("identify %d", frame.session_id)
                self.send(reply)
        elif frame.command == CMD_LOGIN and frame.session_id == SESSION_LOGOUT:
            self._logout(frame.payload)
        elif frame.command == CMD_LOGIN:
            self._login(frame.payload)
        elif frame.command == CMD_DATA:
            self._data(frame)
        else:
            logger.warning("unknown command 0x%02x: %s", frame.command, frame.raw.hex())

    def _login(self, payload: bytes) -> None:
        # 5a 01 01 | client (8) | pw len | credential (32) | trailer (4) | user len | user
        if len(payload) < 48:
            logger.warning("short login: %s", payload.hex())
            return
        user = payload[49 : 49 + payload[48]] if len(payload) > 48 else b""
        status = LOGIN_OK
        if payload[12:44] != credential(self.password):
            status = LOGIN_BAD_CREDENTIAL
        elif self.username is not None and user != self.username.encode():
            status = LOGIN_UNKNOWN_USER
        elif self.key is not None and self.strict_busy:
            status = LOGIN_BUSY
        if status != LOGIN_OK:
            logger.warning("login of %r refused: status 0x%02x", user, status)
            self.send(build_frame(CMD_LOGIN, SESSION_LOGIN, bytes([status])))
            return
        self.selector, self.mode = os.urandom(1)[0], os.urandom(1)[0]
        self.key = os.urandom(16)
        self._reset_transactions()
        label = self.state.get(0x0007, 1, 1) or b"System Master".ljust(16, b" ")
        plain = (
            bytes([self.selector, self.mode])
            + self.key
            + bytes.fromhex("0112000000")
            + label[:16].ljust(16, b" ")
            + b"\x00\x00"
        )
        plain += bytes([PAD]) * (-len(plain) % BLOCK)
        # The panel sends one byte less than the block it encrypted
        reply = encrypt(plain, self.password)[:-1]
        logger.info(
            "login of %r accepted: session %02x %02x", user, self.selector, self.mode
        )
        self._log_event(EV_SPECIAL, 2)
        self.send(build_frame(CMD_LOGIN, SESSION_LOGIN, bytes([LOGIN_OK]) + reply))

    def _logout(self, payload: bytes) -> None:
        logger.info("logout of session %s", payload.hex())
        if self.key is not None and payload[:2] == bytes([self.selector, self.mode]):
            self.key = None
            self._reset_transactions()
            self._log_event(EV_SPECIAL, 3)
        self.send(build_frame(CMD_LOGIN, SESSION_LOGOUT, b"\x00" + payload[:2]))

    def _reset_transactions(self) -> None:
        self._outgoing.clear()
        self._reply_fragment.clear()
        self._last_request.clear()

    def _data(self, frame: Frame) -> None:
        if self.key is None or frame.session_id != self.selector:
            logger.debug("data for no open session")
            return
        header, data = parse_data_payload(frame.payload, self.key)
        if header.kind in (KIND_ACK, KIND_ACK_DUPLICATE):
            self._host_ack(header)
        elif header.kind == KIND_DATA and data is not None:
            self._request(header, data)
        else:
            logger.warning("unknown data kind 0x%02x", header.kind)

    def _ack_header(self, header: DataHeader) -> DataHeader:
        return DataHeader(
            header.tid, header.fragment, KIND_ACK, header.service, self.selector, self.mode
        )

    def _request(self, header: DataHeader, data: bytes) -> None:
        self.send(build_data_frame(self._ack_header(header), self.key))
        request_id = (header.fragment, data)
        if request_id == self._last_request.get(header.tid):
            logger.debug("repeated request tid=%d, not done again", header.tid)
            if header.tid in self._outgoing:
                self._send_fragment(self._outgoing[header.tid])
            return
        self._last_request[header.tid] = request_id
        if header.service == SERVICE_OBJECTS:
            replies = self._objects(data)
        elif header.service == SERVICE_CONTROL:
            replies = self._control(data)
        elif header.service == SERVICE_PROGRAMMING:
            replies = self._programming(data)
        elif header.service == SERVICE_EVENT_LOG:
            replies = self._event_log(data)
        else:
            logger.warning("unknown service 0x%02x: %s", header.service, data.hex())
            return
        # Reply fragments are numbered across the request's fragments of one tid
        if header.fragment & ~LAST_FRAGMENT == 1:
            self._reply_fragment[header.tid] = 0
        out = Outgoing(header, replies)
        self._outgoing[header.tid] = out
        self._send_fragment(out)

    def _send_fragment(self, out: Outgoing) -> None:
        tid = out.header.tid
        last = out.index == len(out.fragments) - 1
        if out.tries == 0:
            self._reply_fragment[tid] = self._reply_fragment.get(tid, 0) + 1
        fragment = self._reply_fragment[tid] | (LAST_FRAGMENT if last else 0)
        header = DataHeader(tid, fragment, KIND_DATA, out.header.service, self.selector, self.mode)
        out.sent_at = self.clock()
        out.tries += 1
        self.send(build_data_frame(header, self.key, out.fragments[out.index]))

    def _host_ack(self, header: DataHeader) -> None:
        out = self._outgoing.get(header.tid)
        if out is None:
            return
        if out.index >= len(out.fragments) - 1:
            del self._outgoing[header.tid]
            return
        out.index += 1
        out.tries = 0
        self._send_fragment(out)

    def tick(self) -> None:
        """Timers: exit delays and replies the host did not ack."""
        now = self.clock()
        for partition in self.partitions.values():
            if partition.exit_until is not None and now >= partition.exit_until:
                partition.exit_until = None
                partition.armed = True
                self.counter = self.counter + 1 & 0xFF
                logger.info("partition %d armed", partition.number)
        for tid, out in list(self._outgoing.items()):
            if now - out.sent_at < ACK_RESEND:
                continue
            if out.tries >= ACK_RESEND_TRIES:
                del self._outgoing[tid]
            else:
                self._send_fragment(out)

    # -- service 0x17: objects -------------------------------------------------
    def _objects(self, data: bytes) -> list[bytes]:
        packer = _Packer()
        for record in split_records(data):
            op = record[0]
            obj, index = int.from_bytes(record[2:4], "big"), int.from_bytes(record[4:6], "big")
            if op == OP_READ:
                fields = [record[i] for i in range(7, len(record) - 1, 2)]
                self._read_record(packer, obj, index, fields)
            elif op == OP_WRITE:
                packer.record(self._write_record(obj, index, record))
            elif op == OP_SET_TIME:
                packer.record(self._set_time_record(obj, index, record))
            else:
                logger.warning("unknown object op 0x%02x: %s", op, record.hex())
        return packer.finish()

    def value(self, obj: int, index: int, fid: int) -> bytes | None:
        """What a read answers: the emulated value with the overrides on top."""
        value = self._value(obj, index, fid)
        forced = self.overrides.get((obj, index, fid))
        if not forced:
            return value
        data = bytearray(value or b"")
        for offset, byte in forced.items():
            if offset >= len(data):
                data.extend(bytes(offset + 1 - len(data)))
            data[offset] = byte
        return bytes(data)

    def poke(self, obj: int, index: int, fid: int, offset: int, byte: int) -> bytes:
        """Force one byte of a field; the new value."""
        if not 0 <= byte <= 0xFF or offset < 0:
            raise ValueError("byte 0-255 at an offset from 0")
        size = len(self._value(obj, index, fid) or b"")
        if offset >= size:
            logger.warning(
                "0x%04x #%d f%d is %d bytes: offset %d makes it longer", obj, index, fid, size, offset
            )
        self.overrides.setdefault((obj, index, fid), {})[offset] = byte
        self._bump()  # so that status objects, read on a counter change, are read again
        return self.value(obj, index, fid)

    def toggle_bit(self, obj: int, index: int, fid: int, offset: int, bit: int) -> bytes:
        if not 0 <= bit <= 7:
            raise ValueError("bit 0-7")
        current = self.value(obj, index, fid) or b""
        byte = current[offset] if offset < len(current) else 0
        return self.poke(obj, index, fid, offset, byte ^ (1 << bit))

    def unpoke(self, key: tuple[int, int, int] | None = None) -> None:
        """Drop the overrides of one field, or all of them."""
        if key is None:
            self.overrides.clear()
        else:
            self.overrides.pop(key, None)
        self._bump()

    def _value(self, obj: int, index: int, fid: int) -> bytes | None:
        if obj == OBJ_ZONE_STATUS and fid == 0:
            zone = self.zones.get(index)
            if zone is None:
                return None
            first = ZONE_ALARM_OPEN if zone.in_alarm else ZONE_OPEN if zone.open else 0
            if index in self.bypassed:
                first |= ZONE_BYPASSED
            if zone.tampered:
                first |= ZONE_TAMPER
            if zone.low_battery:
                first |= ZONE_LOW_BATTERY
            flags = 0
            if any(p.exit_until is not None for p in self.partitions.values()):
                flags |= ZONE_EXIT_DELAY
            if zone.in_alarm:
                flags |= ZONE_IN_ALARM
            if zone.alarm_memory:
                flags |= ZONE_ALARM_MEMORY
            return bytes([first, flags, 0])
        if obj == OBJ_PARTITION_STATUS and fid == 0 and index in self.partitions:
            return self.partitions[index].status
        if obj == OBJ_SYSTEM and fid == 1:
            rest = self.state.get(obj, index, fid) or bytes(8)
            return bytes([self.counter]) + rest[1:]
        if obj == OBJ_CLOCK and fid == 1:
            now = datetime.datetime.now() + self.clock_offset
            return bytes(
                [now.year // 100, now.year % 100, now.month, now.day, now.hour, now.minute]
            )
        return self.state.get(obj, index, fid)

    def _read_record(self, packer: "_Packer", obj: int, index: int, fields: list[int]) -> None:
        head = obj.to_bytes(2, "big") + index.to_bytes(2, "big") + b"\x00\x00"
        for fid in fields:
            count, _ = self.reads.get((obj, index, fid), (0, 0.0))
            self.reads[(obj, index, fid)] = (count + 1, self.clock())
            value = self.value(obj, index, fid)
            if value is None:
                logger.warning("read of unknown object 0x%04x #%d f%d", obj, index, fid)
                value, status = b"", 1
            else:
                status = 0
            packer.read_field(head, bytes([fid, status]) + len(value).to_bytes(2, "big") + value)
        packer.end_record()

    def _write_record(self, obj: int, index: int, record: bytes) -> bytes:
        written = b""
        i = 7
        while i + 3 <= len(record):
            fid = record[i]
            size = int.from_bytes(record[i + 1 : i + 3], "big")
            value = record[i + 3 : i + 3 + size]
            self.state.set(obj, index, fid, value)
            logger.info("write 0x%04x #%d f%d = %s", obj, index, fid, _shown(obj, value))
            written += bytes([fid, 0, 0])
            i += 3 + size
        head = obj.to_bytes(2, "big") + index.to_bytes(2, "big") + b"\x00\x00"
        return bytes([OP_WRITE, 2 + len(head) + len(written)]) + head + written

    def _set_time_record(self, obj: int, index: int, record: bytes) -> bytes:
        fid = record[7]
        size = int.from_bytes(record[8:10], "big")
        date = record[10 : 10 + size]
        try:
            target = datetime.datetime(
                date[0] * 100 + date[1], date[2], date[3], date[4], date[5]
            )
            self.clock_offset = target - datetime.datetime.now()
            logger.info("clock set to %s", target)
        except (ValueError, IndexError):
            logger.warning("bad clock write: %s", record.hex())
        body = obj.to_bytes(2, "big") + index.to_bytes(2, "big") + bytes(
            [0, 0, 4, 0, fid, 0, 0]
        )
        return bytes([OP_SET_TIME, 2 + len(body)]) + body

    # -- service 0x18: control -------------------------------------------------
    def _control(self, data: bytes) -> list[bytes]:
        target_type, action, target = data[0], data[11], data[12]
        if target_type == CONTROL_ZONE:
            if action:
                self.bypassed.add(target)
            else:
                self.bypassed.discard(target)
            self._bump()
            logger.info("zone %d bypass %s", target, "on" if action else "off")
        elif target_type == CONTROL_PGM:
            command = PGM_ACTIONS.get(action)
            if command is None:
                logger.warning("unknown output action 0x%02x", action)
            else:
                self.outputs[target] = command
                logger.info("output %d %s", target, command)
        elif target_type == CONTROL_PARTITION:
            partition = self.partitions.get(target)
            if partition is None:
                logger.warning("control of unknown partition %d", target)
            elif action == ACTION_DISARM:
                self.disarm(target, from_software=True)
            elif action in ACTION_MODES:
                self.arm(target, ACTION_MODES[action], from_software=True)
            else:
                logger.warning("unknown partition action 0x%02x", action)
        else:
            logger.warning("unknown control type 0x%02x", target_type)
        return [data[:11] + bytes(3)]

    # -- service 0x1a: programming session ------------------------------------
    def _programming(self, data: bytes) -> list[bytes]:
        logger.info("programming %s", "begin" if data[0] == 0 else "end")
        return [data[:8] + bytes(2)]

    # -- service 0x22: event log ----------------------------------------------
    def _event_log(self, data: bytes) -> list[bytes]:
        replies = []
        for record in split_records(data):
            op = record[0]
            if op == 0x02:
                replies.append(self.state.log_id or bytes.fromhex("02160000000700") + bytes(15))
                continue
            first = int.from_bytes(record[5:9], "little")
            last = int.from_bytes(record[9:13], "little")
            numbers = sorted(self.state.events)
            newest = numbers[-1] if numbers else first
            oldest = numbers[0] if numbers else first
            if op == 0x01:
                start = max(first, oldest)
                replies.append(_log_header(0x01, start, newest, max(0, newest - start + 1)))
            elif op == 0x00:
                wanted = [n for n in numbers if first <= n <= last]
                for i in range(0, max(len(wanted), 1), EVENTS_PER_FRAGMENT):
                    part = wanted[i : i + EVENTS_PER_FRAGMENT]
                    head = _log_header(
                        0x00, part[0] if part else first, part[-1] if part else first, len(part)
                    )
                    body = b"".join(self.state.events[n] for n in part)
                    replies.append(bytes([0x00, len(head) + len(body)]) + head[2:] + body)
            else:
                logger.warning("unknown event log op 0x%02x: %s", op, record.hex())
        return _fragments(replies)

    def log_event(self, major: int, minor: int, area: int = 1) -> int:
        """Add an event to the log, as the panel saves it; its number."""
        if not (0 <= major <= 0xFF and 0 <= minor <= 0xFF and 0 <= area <= 0xFF):
            raise ValueError("major, minor and area are 0-255")
        self._log_event(major, minor, area)
        self._bump()
        return self._next_event - 1

    def _log_event(self, major: int, minor: int, area: int = 1) -> None:
        label_type, label = EVENT_LABEL_SYSTEM, bytes(16)
        if major in ZONE_EVENTS:
            label_type = EVENT_LABEL_ZONE
            label = (self.state.get(OBJ_ZONE, minor, 1) or bytes(16))[:16].ljust(16, b" ")
        elif major in USER_EVENTS:
            label_type = EVENT_LABEL_USER
            label = (self.state.get(0x0007, minor, 1) or bytes(16))[:16].ljust(16, b" ")
        now = datetime.datetime.now() + self.clock_offset
        number = self._next_event
        self._next_event += 1
        self.state.events[number] = (
            number.to_bytes(4, "little")
            + bytes([0x1F, major, minor, area])
            + bytes(
                [now.year // 100, now.year % 100, now.month, now.day, now.hour, now.minute]
            )
            + bytes.fromhex("000100fbff")
            + bytes([label_type])
            + label
        )
        assert len(self.state.events[number]) == EVENT_LEN

    # -- the alarm -------------------------------------------------------------
    def _zone_armed_by(self, zone: int, partition: Partition) -> bool:
        setup = self.state.get(OBJ_ZONE, zone, 0) or b""
        if len(setup) < 4 or not setup[2] or zone in self.bypassed:
            return False
        if setup[3] and not setup[3] & partition.number:
            return False
        if setup[2] in ZONE_FULL_ONLY:
            return partition.mode == MODE_FULL
        if setup[2] in ZONE_SLEEP_FULL:
            return partition.mode in (MODE_SLEEP, MODE_FULL)
        return True

    def _bump(self) -> None:
        self.counter = self.counter + 1 & 0xFF

    def arm(self, number: int, mode: int, from_software: bool = False) -> None:
        partition = self.partitions[number]
        delay = (self.state.get(OBJ_AREA, number, 1) or bytes([30]))[0]
        partition.mode = mode
        partition.armed = False
        partition.alarm_memory = False
        partition.exit_until = self.clock() + delay
        for index, zone in self.zones.items():
            zone.alarm_memory = False
            zone.forced_open = zone.open and self._zone_armed_by(index, partition)
        partition.forced = any(zone.forced_open for zone in self.zones.values())
        if mode != MODE_FULL:
            self._log_event(EV_ARM_MODE, 3 if mode == MODE_STAY else 4, number)
        if from_software:
            self._log_event(EV_SPECIAL_ARM, 5, number)
        if mode != MODE_FULL:
            self._log_event(EV_SPECIAL_ARM, 3, number)
        self._bump()
        logger.info(
            "partition %d arming (%s), exit delay %d s%s",
            number,
            MODE_NAMES[mode],
            delay,
            ", with an open zone" if partition.forced else "",
        )

    def disarm(self, number: int, from_software: bool = False) -> None:
        partition = self.partitions[number]
        had_alarm = partition.in_alarm
        partition.mode = 0
        partition.armed = False
        partition.forced = False
        partition.in_alarm = False
        partition.exit_until = None
        partition.alarm_memory = partition.alarm_memory or had_alarm
        for zone in self.zones.values():
            zone.in_alarm = False
            zone.forced_open = False
        if from_software:
            if had_alarm:
                self._log_event(EV_SPECIAL_DISARM, 3, number)
                self._log_event(EV_SPECIAL_DISARM, 2, number)
            else:
                self._log_event(EV_SPECIAL_DISARM, 1, number)
            # a disarm from the PC does not move the counter on the real panel
        else:
            self._log_event(EV_DISARM_USER, 1, number)
            self._bump()
        logger.info("partition %d disarmed", number)

    def set_zone(self, index: int, is_open: bool) -> None:
        zone = self.zones[index]
        if zone.open == is_open:
            return
        zone.open = is_open
        self._bump()
        logger.info("zone %d %s", index, "open" if is_open else "closed")
        if not is_open:
            zone.forced_open = False
            if zone.in_alarm:
                self._log_event(EV_ZONE_RESTORE, index)
            return
        for partition in self.partitions.values():
            if (
                partition.armed
                and not zone.forced_open
                and self._zone_armed_by(index, partition)
            ):
                self._trigger(index, partition)

    def _trigger(self, index: int, partition: Partition) -> None:
        zone = self.zones[index]
        zone.in_alarm = True
        zone.alarm_memory = True
        partition.in_alarm = True
        partition.alarm_memory = True
        self._log_event(EV_ZONE_ALARM, index, partition.number)
        self._bump()
        logger.warning("ALARM on zone %d, partition %d", index, partition.number)

    # -- troubles ---------------------------------------------------------------
    def _trouble_bytes(self) -> bytearray:
        value = self.state.get(OBJ_TROUBLES, TROUBLES_INDEX, TROUBLES_FIELD) or b""
        return bytearray(value.ljust(TROUBLES_LEN, b"\x00"))

    def active_troubles(self) -> list[str]:
        data = self._trouble_bytes()
        return [t.name for t in TROUBLES if data[t.byte] & t.mask]

    def set_trouble(self, name: str, on: bool = True) -> bool:
        """Set or clear a system trouble, with its event; False if unchanged."""
        trouble = BY_NAME.get(name)
        if trouble is None:
            raise KeyError(f"unknown trouble {name!r}")
        data = self._trouble_bytes()
        if bool(data[trouble.byte] & trouble.mask) == on:
            return False
        data[trouble.byte] ^= trouble.mask
        # Kept in the state, so that `save` keeps it, as the panel does
        self.state.set(OBJ_TROUBLES, TROUBLES_INDEX, TROUBLES_FIELD, bytes(data))
        if trouble.event is not None:
            self._log_event(EV_TROUBLE if on else EV_TROUBLE_RESTORE, trouble.event)
        self._bump()
        logger.info("trouble %s %s", trouble.text, "on" if on else "restored")
        return True

    def set_zone_trouble(self, index: int, kind: str, on: bool = True) -> bool:
        """kind "tamper" or "low_battery"; False if unchanged."""
        zone = self.zones[index]
        attr, events = {
            "tamper": ("tampered", (EV_ZONE_TAMPER, EV_ZONE_TAMPER_RESTORE)),
            "low_battery": ("low_battery", (EV_ZONE_LOW_BATTERY, EV_ZONE_LOW_BATTERY_RESTORE)),
        }[kind]
        if getattr(zone, attr) == on:
            return False
        setattr(zone, attr, on)
        self._log_event(events[0] if on else events[1], index)
        self._bump()
        logger.info("zone %d %s %s", index, kind.replace("_", " "), "on" if on else "restored")
        return True

    def status_text(self) -> str:
        lines = [
            f"session: {'open' if self.key else 'none'}  change counter: {self.counter}"
        ]
        for partition in self.partitions.values():
            state = "disarmed"
            if partition.in_alarm:
                state = "ALARM"
            elif partition.exit_until is not None:
                state = f"exit delay ({MODE_NAMES[partition.mode]})"
            elif partition.armed:
                state = f"armed ({MODE_NAMES[partition.mode]})"
            lines.append(f"partition {partition.number}: {state}")
        opened = [i for i, z in self.zones.items() if z.open]
        lines.append(f"open zones: {opened or 'none'}  bypassed: {sorted(self.bypassed) or 'none'}")
        tampered = [i for i, z in self.zones.items() if z.tampered]
        low = [i for i, z in self.zones.items() if z.low_battery]
        if tampered or low:
            lines.append(f"tampered zones: {tampered or 'none'}  low battery: {low or 'none'}")
        lines.append(f"troubles: {', '.join(self.active_troubles()) or 'none'}")
        if self.outputs:
            lines.append(
                "outputs: " + ", ".join(f"{i} {c}" for i, c in sorted(self.outputs.items()))
            )
        return "\n".join(lines)


def legacy_identify_reply(serial: bytes) -> bytes:
    """As the real panel: protocol 4, MG6250, firmware 1.25 build 3."""
    body = (
        bytes.fromhex("72ff0402000 1b1 64 01 01 25 03".replace(" ", ""))
        + serial
        + bytes.fromhex("0000 0207 03 28 01 20 11 59 3f57".replace(" ", ""))
        + b"MG6250\x00\x00"
    )
    return body + bytes([sum(body) & 0xFF])


def _shown(obj: int, value: bytes) -> str:
    """Do not log codes and passwords."""
    return "<hidden>" if obj in (0x0007, OBJ_INSTALLER) else value.hex()


def _log_header(op: int, first: int, last: int, count: int) -> bytes:
    body = (
        bytes.fromhex("0000010100")
        + first.to_bytes(4, "little")
        + last.to_bytes(4, "little")
        + count.to_bytes(4, "little")
    )
    return bytes([op, 2 + len(body)]) + body


class _Packer:
    """Fills reply fragments as the panel does: an object that does not fit is split
    between two fields, and goes on in a new record of the next fragment."""

    def __init__(self):
        self.fragments = []
        self.current = b""
        self.head = None
        self.items = b""

    def _record_bytes(self) -> bytes:
        return bytes([OP_READ, 2 + len(self.head) + len(self.items)]) + self.head + self.items

    def end_record(self) -> None:
        if self.head is not None and self.items:
            self.current += self._record_bytes()
        self.head, self.items = None, b""

    def _flush(self) -> None:
        if self.current:
            self.fragments.append(self.current)
        self.current = b""

    def read_field(self, head: bytes, item: bytes) -> None:
        if self.head != head:
            self.end_record()
            self.head = head
        size = len(self.current) + 2 + len(head) + len(self.items) + len(item)
        if size > MAX_FRAGMENT_DATA:
            self.end_record()
            self._flush()
            self.head = head
        self.items += item

    def record(self, record: bytes) -> None:
        self.end_record()
        if len(self.current) + len(record) > MAX_FRAGMENT_DATA:
            self._flush()
        self.current += record

    def finish(self) -> list[bytes]:
        self.end_record()
        self._flush()
        return self.fragments or [b""]


def _fragments(records: list[bytes]) -> list[bytes]:
    """Group whole records into reply fragments that fit in a frame."""
    packer = _Packer()
    for record in records:
        packer.record(record)
    return packer.finish()
