from mg6250_emulator.importer import Importer
from mg6250_emulator.panel import Panel, legacy_identify_reply
from mg6250_emulator.protocol import (
    CMD_DATA,
    CMD_IDENTIFY,
    CMD_LEGACY_IDENTIFY,
    CMD_LOGIN,
    KIND_ACK,
    KIND_DATA,
    LAST_FRAGMENT,
    MAX_FRAGMENT_DATA,
    SERVICE_CONTROL,
    SERVICE_EVENT_LOG,
    SERVICE_OBJECTS,
    SERVICE_PROGRAMMING,
    DataHeader,
    Framer,
    build_frame,
    credential,
    decrypt,
    encrypt,
    parse_data_payload,
    parse_frame,
    parse_read_fields,
    split_records,
)
from mg6250_emulator.state import PanelState, demo_state

# Frames captured from a panel with the default PC password, 'admin'
IDENTIFY = bytes.fromhex("de00000a00000001951a")
LOGOUT = bytes.fromhex("de01000c00000001916928b5")
LOGOUT_REPLY = bytes.fromhex("de01000d0000000100" "9169a6d1")
LOGIN_REPLY = bytes.fromhex(
    "de01003a00000002007fed6b10ac84fdb756fc3afeaa06592f7fd7e322e899caa93a"
    "572696c39099f728fbc7ea9d344dc559588b81f6c3f44c2c"
)
# Made-up client field: the panel does not check it
CLIENT_FIELD = bytes.fromhex("0200000000010000")
PANEL_SERIAL = bytes.fromhex("01020304")


class Clock:
    now = 100.0

    def __call__(self):
        return self.now


class Host:
    """BabyWare's side: logs in, sends requests and acks every fragment."""

    def __init__(self, panel: Panel):
        self.panel = panel
        self.framer = Framer()
        self.received = []
        panel.send = lambda data: self.received.extend(self.framer.feed(data))
        self.tid = 0
        self.selector = self.mode = self.key = None

    def send(self, frame: bytes):
        self.panel.receive(parse_frame(frame))

    def login(self, password=b"admin", user=b"admin"):
        payload = (
            bytes.fromhex("5a0101")
            + CLIENT_FIELD
            + bytes([len(password)])
            + credential(password)
            + bytes.fromhex("02000100")
            + bytes([len(user)])
            + user
        )
        self.received.clear()
        self.send(build_frame(CMD_LOGIN, 2, payload))
        reply = self.received[-1]
        if reply.payload[0] == 0:
            plain = decrypt(reply.payload[1:] + b"\xee", password)
            self.selector, self.mode, self.key = plain[0], plain[1], plain[2:18]
            self.label = plain[23:39]
        return reply

    def header(self, tid, fragment, kind, service):
        return DataHeader(tid, fragment, kind, service, self.selector, self.mode)

    def frame(self, header, data=None):
        payload = bytes([self.mode]) + encrypt(header.build(0xEE), self.key)
        if data is None:
            payload += b"\x00"
        else:
            payload += bytes([1, -len(data) % 16]) + encrypt(data, self.key)
        return build_frame(CMD_DATA, self.selector, payload)

    def request(self, service, data, fragment=LAST_FRAGMENT | 1, tid=None):
        """The reply fragments' data; asserts the panel's ack comes first."""
        if tid is None:
            self.tid += 1
            tid = self.tid
        self.received.clear()
        self.send(self.frame(self.header(tid, fragment, KIND_DATA, service), data))
        header, data = parse_data_payload(self.received[0].payload, self.key)
        assert header.kind == KIND_ACK and data is None
        fragments = []
        while True:
            frame = self.received[-1]
            header, data = parse_data_payload(frame.payload, self.key)
            assert header.kind == KIND_DATA and header.tid == tid
            fragments.append(data)
            self.last_fragment = header.fragment
            self.send(self.frame(self.header(tid, header.fragment, KIND_ACK, service)))
            if header.fragment & LAST_FRAGMENT:
                return fragments
            assert self.received[-1] is not frame


def make(clock=None, **kwargs):
    panel = Panel(demo_state(), clock=clock or Clock(), **kwargs)
    return panel, Host(panel)


def read(obj, index, *fields):
    body = obj.to_bytes(2, "big") + index.to_bytes(2, "big") + b"\x00"
    body += b"".join(bytes([f, 0]) for f in fields)
    return bytes([0, 2 + len(body)]) + body


def read_objects(host, *requests):
    data = b"".join(read(*r) for r in requests)
    result = {}
    for fragment in host.request(SERVICE_OBJECTS, data):
        for record in split_records(fragment):
            key = (int.from_bytes(record[2:4], "big"), int.from_bytes(record[4:6], "big"))
            result.setdefault(key, {}).update(parse_read_fields(record))
    return result


def control(type_, action, target):
    return (
        bytes([type_, 0xFF])
        + bytes(5)
        + PANEL_SERIAL
        + bytes([action, target])
        + bytes.fromhex("0001000000")
    )


def partition_status(host, index=1):
    return read_objects(host, (0x25, index, 0))[(0x25, index)][0][:3].hex(" ")


# -- crypto and frames, against captured bytes ------------------------------------
def test_identify_answers_both_sessions():
    panel, host = make()
    host.send(IDENTIFY)
    assert host.received[-1].raw == panel.state.identify[1]
    assert host.received[-1].command == CMD_IDENTIFY
    host.send(build_frame(CMD_IDENTIFY, 2))
    assert host.received[-1].session_id == 2


def test_legacy_identify_reply_matches_the_real_panel():
    reply = legacy_identify_reply(PANEL_SERIAL)
    assert len(reply) == 37
    assert reply[:16] == bytes.fromhex("72ff04020001b16401012503") + PANEL_SERIAL
    assert reply[-1] == 0x77  # the real panel's checksum, for this serial
    assert reply[28:36] == b"MG6250\x00\x00"


def test_framer_answers_the_legacy_identify_between_frames():
    panel, host = make()
    request = bytes([0x72]) + bytes(35) + bytes([0x72])
    assert Framer().feed(request[:10]) == []
    framer = Framer()
    frames = framer.feed(request + IDENTIFY)
    assert [f.command for f in frames] == [CMD_LEGACY_IDENTIFY, CMD_IDENTIFY]
    panel.send = lambda data: host.received.append(data)
    panel.receive(frames[0])
    assert host.received[-1][:2] == b"\x72\xff"


def test_identify_frame_matches_capture():
    assert build_frame(CMD_IDENTIFY, 1) == IDENTIFY


def test_captured_login_reply_gives_the_session_key():
    payload = parse_frame(LOGIN_REPLY).payload
    assert Importer("admin")._login_key(payload).hex()[:4] == decrypt(
        payload[1:] + b"\xee", b"admin"
    )[2:4].hex()


def test_framer_reassembles_and_resynchronises():
    framer = Framer()
    assert framer.feed(b"\x00\xde\x00" + IDENTIFY[:5]) == []
    frames = framer.feed(IDENTIFY[5:] + IDENTIFY)
    assert [f.raw for f in frames] == [IDENTIFY, IDENTIFY]


# -- login and logout ---------------------------------------------------------------
def test_login_reply_is_47_bytes_with_the_session():
    panel, host = make()
    reply = host.login()
    assert reply.payload[0] == 0
    assert len(reply.raw) == len(LOGIN_REPLY) == 58
    assert host.key == panel.key
    # The last block is garbled: the panel sends one byte less, as captured
    assert host.label[:9] == b"System Ma"


def test_login_with_wrong_password_is_refused():
    panel, host = make()
    assert host.login(password=b"wrong").payload == b"\x84"
    assert panel.key is None


def test_login_of_unknown_user_is_refused_when_a_name_is_set():
    panel, host = make(username="admin")
    assert host.login(user=b"other").payload == b"\x83"


def test_second_login_replaces_the_session_unless_strict():
    panel, host = make()
    host.login()
    first = host.key
    assert host.login().payload[0] == 0
    assert host.key != first


def test_strict_busy_until_logout_matches_the_real_panel():
    panel, host = make(strict_busy=True)
    host.login()
    assert host.login().payload == b"\x05"
    host.send(build_frame(CMD_LOGIN, 1, bytes([host.selector, host.mode])))
    assert host.received[-1].payload == b"\x00" + bytes([host.selector, host.mode])
    assert host.login().payload[0] == 0


def test_logout_frame_matches_capture_layout():
    panel, host = make()
    host.login()
    panel.selector, panel.mode = 0x91, 0x69
    host.send(LOGOUT)
    assert host.received[-1].raw == LOGOUT_REPLY
    assert panel.key is None


# -- objects ------------------------------------------------------------------------
def test_read_returns_labels_and_settings():
    panel, host = make()
    host.login()
    records = read_objects(host, (0x01, 2, 0, 1), (0x1A, 1, 2))
    assert records[(0x01, 2)][1].rstrip() == b"WINDOW KITCHEN"
    assert records[(0x1A, 1)][2].rstrip() == b"Area 1"


def test_long_reads_are_split_in_fragments_that_fit():
    panel, host = make()
    host.login()
    data = b"".join(read(0x1E, i, 0) for i in range(1, 24))
    fragments = host.request(SERVICE_OBJECTS, data)
    assert len(fragments) > 1
    assert all(len(f) + (-len(f) % 16) <= MAX_FRAGMENT_DATA for f in fragments)


def test_object_that_does_not_fit_goes_on_in_the_next_fragment():
    # zones_users: 3 and a bit zones per fragment, the 4th split between two fields
    panel, host = make()
    host.login()
    data = b"".join(read(0x01, i, 1, 0, 6, 2, 3, 4, 5) for i in range(1, 6))
    fragments = host.request(SERVICE_OBJECTS, data)
    records = [split_records(f) for f in fragments]
    assert len(records[0]) == 4
    assert records[0][-1][2:6] == records[1][0][2:6]  # the same zone goes on
    assert len(records[0][-1]) != len(records[1][0])
    assert host.last_fragment & LAST_FRAGMENT


def test_reply_fragments_are_numbered_across_request_fragments():
    panel, host = make()
    host.login()
    data = b"".join(read(0x1E, i, 0) for i in range(1, 24))
    first = host.request(SERVICE_OBJECTS, data, fragment=1, tid=9)
    second = host.request(SERVICE_OBJECTS, data[:-1] + data[-1:], fragment=2, tid=9)
    # capture: request fragment 1 gets replies 1, 2L and request fragment 2 gets 3, 4L
    assert host.last_fragment & 0x7FFF == len(first) + len(second)


def test_transactions_run_side_by_side():
    # BabyWare sends an event log read between the fragments of an object read
    panel, host = make()
    host.login()
    zones = b"".join(read(0x1E, i, 0) for i in range(1, 24))

    def fragments(tid, fragment, service, data):
        host.received.clear()
        host.send(host.frame(host.header(tid, fragment, KIND_DATA, service), data))
        return [parse_data_payload(f.payload, host.key)[0] for f in host.received]

    first = fragments(5, 1, SERVICE_OBJECTS, zones)
    assert [(h.kind, h.tid, h.fragment) for h in first] == [
        (KIND_ACK, 5, 1),
        (KIND_DATA, 5, 1),
    ]
    other = fragments(6, LAST_FRAGMENT | 1, SERVICE_EVENT_LOG, bytes.fromhex("02040000"))
    assert (other[-1].tid, other[-1].fragment) == (6, LAST_FRAGMENT | 1)
    # The ack of tid 5 still brings its next fragment, numbered in its own sequence
    host.received.clear()
    host.send(host.frame(host.header(5, 1, KIND_ACK, SERVICE_OBJECTS)))
    header = parse_data_payload(host.received[-1].payload, host.key)[0]
    assert (header.tid, header.fragment) == (5, LAST_FRAGMENT | 2)


def test_repeated_request_is_not_done_twice():
    panel, host = make()
    host.login()
    request = control(0, 0x13, 1)
    head = host.header(5, LAST_FRAGMENT | 1, KIND_DATA, SERVICE_CONTROL)
    events = len(panel.state.events)
    host.send(host.frame(head, request))
    after = len(panel.state.events)
    host.send(host.frame(head, request))
    assert after > events and len(panel.state.events) == after


def test_unacked_reply_is_sent_again():
    clock = Clock()
    panel, host = make(clock)
    host.login()
    head = host.header(5, LAST_FRAGMENT | 1, KIND_DATA, SERVICE_OBJECTS)
    host.send(host.frame(head, read(0x25, 1, 0)))
    count = len(host.received)
    clock.now += 2.1
    panel.tick()
    assert len(host.received) == count + 1
    assert host.received[-1].raw == host.received[-2].raw


def test_write_is_stored_and_echoed():
    panel, host = make()
    host.login()
    record = bytes.fromhex("010c00170001000300020205")
    reply = host.request(SERVICE_OBJECTS, record)[0]
    assert reply[:8] == bytes.fromhex("010b001700010000")
    assert reply[8:11] == bytes.fromhex("030000")
    assert read_objects(host, (0x17, 1, 3))[(0x17, 1)][3] == b"\x02\x05"


def test_clock_write_matches_capture_and_moves_the_clock():
    panel, host = make()
    host.login()
    record = bytes.fromhex("05100024000100010006141a0a101404")
    reply = host.request(SERVICE_OBJECTS, record)[0]
    assert reply[:13] == bytes.fromhex("050d0024000100000400010000")
    date = read_objects(host, (0x24, 1, 1))[(0x24, 1)][1]
    assert date[:3] == bytes([20, 26, 10])


def test_programming_session_echoes_with_status():
    panel, host = make()
    host.login()
    begin = host.request(SERVICE_PROGRAMMING, bytes.fromhex("00000000ffffffff3c00"))[0]
    assert begin[:10] == bytes.fromhex("00000000ffffffff0000")
    end = host.request(SERVICE_PROGRAMMING, bytes.fromhex("01000000ffffffff"))[0]
    assert end[:10] == bytes.fromhex("01000000ffffffff0000")


# -- arming, as captured -----------------------------------------------------------
def arm_and_wait(panel, host, clock, action):
    host.request(SERVICE_CONTROL, control(0, action, 1))
    exit_delay = partition_status(host)
    clock.now += 31
    panel.tick()
    return exit_delay, partition_status(host)


def test_arm_modes_match_the_captures():
    for action, expected in (
        (0x11, ("01 00 01", "05 00 00")),
        (0x12, ("02 00 01", "06 00 00")),
        (0x13, ("03 00 01", "07 00 00")),
    ):
        clock = Clock()
        panel, host = make(clock)
        host.login()
        assert arm_and_wait(panel, host, clock, action) == expected


def test_control_reply_matches_capture():
    panel, host = make()
    host.login()
    reply = host.request(SERVICE_CONTROL, control(0, 0x13, 1))[0]
    assert reply[:14] == bytes(reply[:7]) + PANEL_SERIAL + bytes(3)


def test_disarm_from_the_pc_does_not_move_the_counter():
    clock = Clock()
    panel, host = make(clock)
    host.login()
    arm_and_wait(panel, host, clock, 0x13)
    counter = panel.counter
    host.request(SERVICE_CONTROL, control(0, 0x10, 1))
    assert partition_status(host) == "00 00 00"
    assert panel.counter == counter


def test_arm_with_an_open_zone_sets_the_forced_bit_as_captured():
    clock = Clock()
    panel, host = make(clock)
    host.login()
    panel.set_zone(2, True)
    assert arm_and_wait(panel, host, clock, 0x13) == ("03 10 01", "07 10 00")
    panel.set_zone(2, False)
    panel.set_zone(3, True)
    assert partition_status(host).split()[0] == "77"


def test_alarm_matches_the_capture():
    clock = Clock()
    panel, host = make(clock)
    host.login()
    arm_and_wait(panel, host, clock, 0x13)
    panel.set_zone(5, True)
    assert partition_status(host) == "77 02 40"
    status = read_objects(host, (0x1E, 5, 0))[(0x1E, 5)][0]
    assert status[:2] == bytes([4, 0x30])
    host.request(SERVICE_CONTROL, control(0, 0x10, 1))
    assert partition_status(host) == "00 02 00"
    assert read_objects(host, (0x1E, 5, 0))[(0x1E, 5)][0][1] == 0x20


def test_stay_arm_ignores_zones_armed_only_in_full():
    clock = Clock()
    panel, host = make(clock)
    host.login()
    arm_and_wait(panel, host, clock, 0x11)
    panel.set_zone(5, True)  # definition 10: Instant (Full Arm)
    assert partition_status(host) == "05 00 00"


def test_exit_delay_flags_every_zone():
    panel, host = make()
    host.login()
    host.request(SERVICE_CONTROL, control(0, 0x13, 1))
    assert read_objects(host, (0x1E, 40, 0))[(0x1E, 40)][0][1] == 0x04


def test_zone_change_moves_the_counter():
    panel, host = make()
    host.login()
    before = read_objects(host, (0x1C, 1, 1))[(0x1C, 1)][1][0]
    panel.set_zone(2, True)
    assert read_objects(host, (0x1C, 1, 1))[(0x1C, 1)][1][0] == before + 1
    assert read_objects(host, (0x1E, 2, 0))[(0x1E, 2)][0][0] == 1


def test_bypass_is_remembered_and_keeps_the_alarm_quiet():
    clock = Clock()
    panel, host = make(clock)
    host.login()
    reply = host.request(SERVICE_CONTROL, control(1, 1, 3))[0]
    assert reply[:2] == b"\x01\xff"
    assert panel.bypassed == {3}
    arm_and_wait(panel, host, clock, 0x13)
    panel.set_zone(3, True)
    assert partition_status(host).split()[0] == "07"
    host.request(SERVICE_CONTROL, control(1, 0, 3))
    assert panel.bypassed == set()


# -- event log -----------------------------------------------------------------------
def log_range(first):
    return bytes.fromhex("010d000101") + first.to_bytes(4, "little") + b"\xff" * 4


def log_read(first, last):
    return (
        bytes.fromhex("0011000101")
        + first.to_bytes(4, "little")
        + last.to_bytes(4, "little")
        + bytes(4)
    )


def test_event_log_range_and_read():
    clock = Clock()
    panel, host = make(clock)
    host.login()  # logs one event
    arm_and_wait(panel, host, clock, 0x11)  # logs three
    reply = split_records(host.request(SERVICE_EVENT_LOG, log_range(0))[0])[0]
    first = int.from_bytes(reply[7:11], "little")
    last = int.from_bytes(reply[11:15], "little")
    count = int.from_bytes(reply[15:19], "little")
    assert (first, last, count) == (1, 4, 4)
    records = [
        record
        for fragment in host.request(SERVICE_EVENT_LOG, log_read(first, last))
        for record in split_records(fragment)
    ]
    body = b"".join(record[19:] for record in records)
    assert [(body[i + 5], body[i + 6]) for i in range(0, len(body), 36)] == [
        (54, 2),
        (6, 3),
        (41, 5),
        (41, 3),
    ]


def test_event_log_splits_five_events_per_fragment():
    panel, host = make()
    host.login()
    for _ in range(11):
        panel.set_zone(2, True)
        panel._log_event(47, 2)
        panel.set_zone(2, False)
    fragments = host.request(SERVICE_EVENT_LOG, log_read(1, 100))
    assert [len(split_records(f)[0][19:]) // 36 for f in fragments] == [5, 5, 2]


def test_event_log_op2_answers_as_captured():
    panel, host = make()
    host.login()
    reply = host.request(SERVICE_EVENT_LOG, bytes.fromhex("02040000"))[0]
    assert reply[:2] == b"\x02\x16"


# -- state file ------------------------------------------------------------------------
def test_state_round_trip_is_owner_only(tmp_path):
    state = demo_state()
    state.events[5] = bytes(36)
    path = tmp_path / "state.json"
    state.save(path)
    assert path.stat().st_mode & 0o777 == 0o600
    loaded = PanelState.load(path)
    assert loaded.objects == state.objects
    assert loaded.events == state.events
    assert loaded.panel_serial == state.panel_serial


# -- what PAI relies on ------------------------------------------------------------
def test_transaction_id_is_16_bit_past_255():
    panel, host = make()
    host.login()
    for tid in (255, 256, 0x1234):
        host.request(SERVICE_OBJECTS, read(0x1C, 1, 1), tid=tid)


def test_bypassed_zone_status_has_bit_0x20():
    panel, host = make()
    host.login()
    host.request(SERVICE_CONTROL, control(1, 1, 3))
    status = read_objects(host, (0x1E, 3, 0))[(0x1E, 3)][0]
    assert status[0] == 0x20
    panel.set_zone(3, True)
    status = read_objects(host, (0x1E, 3, 0))[(0x1E, 3)][0]
    assert status[0] == 0x21
    host.request(SERVICE_CONTROL, control(1, 0, 3))
    assert read_objects(host, (0x1E, 3, 0))[(0x1E, 3)][0][0] == 0x01


def test_output_control_is_accepted_and_remembered():
    panel, host = make()
    host.login()
    for action, expected in ((0x02, "on"), (0x01, "off"), (0x03, "release")):
        reply = host.request(SERVICE_CONTROL, control(3, action, 2))[0]
        assert reply[:14] == b"\x03\xff" + bytes(5) + PANEL_SERIAL + bytes(3)
        assert panel.outputs[2] == expected


def test_demo_state_has_what_pai_reads_at_startup():
    panel, host = make()
    host.login()
    objects = read_objects(host, (0x17, 1, 1), (0x05, 1, 1), (0x05, 8, 1))
    assert objects[(0x17, 1)][1][0] & 0x40  # two areas
    assert objects[(0x05, 8)][1].startswith(b"Output 08")


# -- overrides, to find what BabyWare shows ---------------------------------------
def test_poke_overrides_a_read_and_moves_the_counter():
    panel, host = make()
    host.login()
    before = panel.counter
    panel.poke(0x1C, 1, 0, 4, 0x81)
    assert panel.counter != before
    value = read_objects(host, (0x1C, 1, 0))[(0x1C, 1)][0]
    assert len(value) == 29 and value[4] == 0x81
    assert panel.state.get(0x1C, 1, 0)[4] == 0  # never in the saved state


def test_poke_works_on_emulated_status_and_bit_toggles():
    panel, host = make()
    host.login()
    panel.toggle_bit(0x1E, 2, 0, 2, 3)
    assert read_objects(host, (0x1E, 2, 0))[(0x1E, 2)][0][2] == 0x08
    panel.toggle_bit(0x1E, 2, 0, 2, 3)
    assert read_objects(host, (0x1E, 2, 0))[(0x1E, 2)][0][2] == 0x00


def test_unpoke_restores_and_reads_are_tracked():
    panel, host = make()
    host.login()
    panel.poke(0x1C, 1, 0, 0, 0xFF)
    panel.poke(0x24, 1, 2, 0, 0x10)
    panel.unpoke((0x1C, 1, 0))
    assert read_objects(host, (0x1C, 1, 0))[(0x1C, 1)][0][0] == 0
    panel.unpoke()
    assert panel.overrides == {}
    read_objects(host, (0x1C, 1, 0))
    assert panel.reads[(0x1C, 1, 0)][0] == 2


def test_console_commands_parse_hex_and_decimal(capsys):
    from mg6250_emulator.cli import run_command

    panel, _ = make()
    assert run_command(panel, "poke 0x1c 1 0 4 0x81", None)
    assert run_command(panel, "bit 28 1 0 4 0", None)
    assert panel.value(0x1C, 1, 0)[4] == 0x80
    assert run_command(panel, "peek 0x1c 1 0", None)
    assert "80*" in capsys.readouterr().out
    assert run_command(panel, "unpoke", None) and panel.overrides == {}


def test_logged_event_is_read_back_with_the_zone_label():
    panel, host = make()
    host.login()
    number = panel.log_event(57, 5)
    reply = host.request(SERVICE_EVENT_LOG, log_read(number, number))[0]
    event = reply[19:19 + 36]
    assert event[:4] == number.to_bytes(4, "little")
    assert event[5:8] == bytes([57, 5, 1])
    assert event[19] == 2 and event[20:36].startswith(b"MOTION HALL")


# -- troubles ------------------------------------------------------------------------
def trouble_bytes(host):
    return read_objects(host, (0x24, 1, 0))[(0x24, 1)][0]


def test_system_trouble_sets_its_bit_and_logs_the_event():
    panel, host = make()
    host.login()
    first_event = panel._next_event
    assert panel.set_trouble("ac_failure")
    assert trouble_bytes(host)[3] == 0x10
    assert panel.state.events[first_event][5:7] == bytes([55, 1])
    assert not panel.set_trouble("ac_failure")  # unchanged: no second event
    panel.set_trouble("rf_interference")
    assert trouble_bytes(host)[3:5] == b"\x10\x10"
    panel.set_trouble("ac_failure", False)
    assert trouble_bytes(host)[3] == 0
    assert panel.state.events[panel._next_event - 1][5:7] == bytes([56, 1])
    assert panel.active_troubles() == ["rf_interference"]


def test_troubles_start_from_the_state():
    state = demo_state()
    state.set(0x24, 1, 0, bytes.fromhex("000000300000000001"))
    panel = Panel(state, clock=Clock())
    assert panel.active_troubles() == ["ac_failure", "console_tamper"]


def test_trouble_bits_match_what_babyware_showed():
    from mg6250_emulator.troubles import BY_NAME

    seen = {  # (byte, bit) set with poke, and the text BabyWare showed
        "gprs_1": (2, 0), "land_1": (2, 4), "gsm_2": (2, 7), "path_2": (1, 2),
        "land_line": (3, 0), "time_lost": (3, 1), "no_battery": (3, 2),
        "low_battery": (3, 3), "ac_failure": (3, 4), "console_tamper": (3, 5),
        "ac_overload": (3, 6), "rf_interference": (4, 4), "gsm_module": (5, 0),
        "ip_module": (6, 0), "internal_landline": (7, 0),
    }
    for name, (byte, bit) in seen.items():
        trouble = BY_NAME[name]
        assert (trouble.byte, trouble.bit, trouble.confirmed) == (byte, bit, True), name


def test_zone_tamper_and_low_battery_bits_and_events():
    panel, host = make()
    host.login()
    first_event = panel._next_event
    panel.set_zone_trouble(5, "tamper")
    panel.set_zone_trouble(5, "low_battery")
    status = read_objects(host, (0x1E, 5, 0))[(0x1E, 5)][0]
    assert status[0] == 0x02 | 0x08
    tamper = panel.state.events[first_event]
    assert tamper[5:7] == bytes([57, 5]) and tamper[19] == 2  # zone label
    assert panel.state.events[first_event + 1][5:7] == bytes([59, 5])
    panel.set_zone_trouble(5, "tamper", False)
    assert panel.state.events[first_event + 2][5:7] == bytes([58, 5])
    assert read_objects(host, (0x1E, 5, 0))[(0x1E, 5)][0][0] == 0x08


def test_trouble_console_commands(capsys):
    from mg6250_emulator.cli import run_command

    panel, _ = make()
    run_command(panel, "trouble time_lost", None)
    run_command(panel, "tamper 3", None)
    run_command(panel, "lowbatt 3 off", None)
    run_command(panel, "trouble nope", None)
    run_command(panel, "troubles", None)
    out = capsys.readouterr().out
    assert "unknown trouble 'nope'" in out
    assert "* " in out and "time_lost" in out
    assert panel.active_troubles() == ["time_lost"] and panel.zones[3].tampered
