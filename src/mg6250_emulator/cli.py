"""Runs the emulator on a virtual serial port, a TCP port or a VirtualBox socket."""

import argparse
import asyncio
import datetime
import logging
import os
import sys
import termios
import tty
from pathlib import Path

from .troubles import TROUBLES
from .panel import MODE_FULL, MODE_SLEEP, MODE_STAY, Panel
from .protocol import Framer
from .state import PanelState, demo_state

logger = logging.getLogger("mg6250")
HELP = """Commands:
  open N / close N     open or close zone N (a sensor)
  arm [stay|sleep]     arm partition 1 from the keypad (full by default), disarm
  status / events N    panel state / the last N stored events (default 10)
  clock M              move the panel clock by M minutes
  save                 write the state file, help, quit
Troubles (with their events in the log):
  troubles             list the trouble names, * = active, ? = bit not confirmed
  trouble NAME [off]   set or clear one, e.g. trouble ac_failure, trouble time_lost off
  tamper N [off]       zone N tampered / restored
  lowbatt N [off]      zone N low battery / restored
Finding what BabyWare shows (numbers: decimal or 0x hex; not saved in the state):
  reads [SECONDS]      fields the client read, recent first (default: last 60 s)
  peek OBJ IDX F       a field as answered now, overrides marked with *
  poke OBJ IDX F OFFSET BYTE    force one byte, e.g. poke 0x1c 1 0 4 0x01
  bit OBJ IDX F OFFSET BIT      toggle one bit (0-7) of a byte
  unpoke [OBJ IDX F]   remove the overrides of a field, or all of them
  event MAJOR MINOR [AREA]      add an event to the log, e.g. event 57 5 (zone 5
                       tampered), event 55 1 (AC failure), event 56 1 (its restore)"""


class Link:
    """One byte stream to a client, with its own reassembly."""

    def __init__(self, panel: Panel, write):
        self.panel = panel
        self._write = write
        self.framer = Framer()

    def write(self, data: bytes) -> None:
        logger.debug("-> %s", data.hex(" "))
        self._write(data)

    def feed(self, data: bytes) -> None:
        # Raw bytes, also those that make no frame (wrong port, speed or protocol)
        logger.debug("<- %s", data.hex(" "))
        for frame in self.framer.feed(data):
            try:
                self.panel.receive(frame)
            except Exception:
                # One bad frame must not stop the emulator
                logger.exception("frame not handled: %s", frame.raw.hex(" "))


class Hub:
    """Sends the panel's bytes to every connected client, like a serial-to-network bridge."""

    def __init__(self):
        self.links: list[Link] = []

    def send(self, data: bytes) -> None:
        for link in list(self.links):
            link.write(data)


async def run_tcp(panel: Panel, hub: Hub, host: str, port: int) -> None:
    async def client(reader, writer):
        peer = writer.get_extra_info("peername")
        logger.info("client connected: %s", peer)
        link = Link(panel, writer.write)
        hub.links.append(link)
        try:
            while data := await reader.read(4096):
                link.feed(data)
        except ConnectionError:
            pass
        finally:
            hub.links.remove(link)
            writer.close()
            logger.info("client gone: %s", peer)

    server = await asyncio.start_server(client, host, port)
    logger.info("TCP bridge on %s:%d", host, port)
    async with server:
        await server.serve_forever()


async def run_vbox(panel: Panel, hub: Hub, path: str) -> None:
    """Connects to VirtualBox's socket: VBoxManage ... changeuartmode1 server <path>."""
    while True:
        try:
            reader, writer = await asyncio.open_unix_connection(path)
        except OSError:
            await asyncio.sleep(1)
            continue
        logger.info("VirtualBox connected on %s", path)
        link = Link(panel, writer.write)
        hub.links.append(link)
        try:
            while data := await reader.read(4096):
                link.feed(data)
        except ConnectionError:
            pass
        hub.links.remove(link)
        writer.close()
        logger.info("VirtualBox gone")
        await asyncio.sleep(1)


async def run_pty(panel: Panel, hub: Hub, link_path: str | None) -> None:
    """A virtual serial port: a pseudo-terminal, reachable from a stable symlink."""
    master, slave = os.openpty()
    tty.setraw(slave)
    attrs = termios.tcgetattr(slave)
    attrs[3] &= ~termios.ECHO
    termios.tcsetattr(slave, termios.TCSANOW, attrs)
    # Keeping the slave open avoids an I/O error each time the client closes it
    name = os.ttyname(slave)
    if link_path:
        path = Path(link_path)
        if path.is_symlink() or path.exists():
            path.unlink()
        path.symlink_to(name)
    logger.info("Virtual serial port: %s%s", name, f" (also {link_path})" if link_path else "")
    os.set_blocking(master, False)
    link = Link(panel, lambda data: os.write(master, data))
    hub.links.append(link)
    loop = asyncio.get_running_loop()
    loop.add_reader(master, lambda: link.feed(os.read(master, 4096)))
    try:
        await asyncio.Event().wait()
    finally:
        loop.remove_reader(master)
        if link_path:
            Path(link_path).unlink(missing_ok=True)


async def ticker(panel: Panel) -> None:
    while True:
        await asyncio.sleep(0.2)
        panel.tick()


def run_command(panel: Panel, line: str, state_path: Path | None) -> bool:
    """False to quit."""
    words = line.split()
    if not words:
        return True
    command, args = words[0].lower(), words[1:]
    try:
        if command in ("open", "close"):
            panel.set_zone(int(args[0]), command == "open")
        elif command == "arm":
            mode = {"stay": MODE_STAY, "sleep": MODE_SLEEP}.get(args[0] if args else "", MODE_FULL)
            panel.arm(1, mode)
        elif command == "disarm":
            panel.disarm(1)
        elif command == "status":
            print(panel.status_text())
        elif command == "events":
            count = int(args[0]) if args else 10
            for number in sorted(panel.state.events)[-count:]:
                event = panel.state.events[number]
                print(f"{number:#x}: code {event[5]} sub {event[6]} area {event[7]}")
        elif command == "clock":
            panel.clock_offset += datetime.timedelta(minutes=int(args[0]))
            print(f"Panel clock moved by {args[0]} minutes")
        elif command == "save":
            if state_path is None:
                print("No state file: start with --state.")
            else:
                panel.state.save(state_path)
                print(f"Saved {state_path}")
        elif command == "troubles":
            print(troubles_text(panel))
        elif command == "trouble":
            on = _on(args[1:])
            changed = panel.set_trouble(args[0], on)
            print(f"{args[0]} {'on' if on else 'off'}" + ("" if changed else " (unchanged)"))
        elif command in ("tamper", "lowbatt"):
            on = _on(args[1:])
            kind = "tamper" if command == "tamper" else "low_battery"
            changed = panel.set_zone_trouble(int(args[0]), kind, on)
            print(f"zone {args[0]} {kind.replace('_', ' ')} {'on' if on else 'off'}"
                  + ("" if changed else " (unchanged)"))
        elif command == "reads":
            print(reads_text(panel, float(args[0]) if args else 60))
        elif command == "peek":
            print(peek_text(panel, *_numbers(args, 3)))
        elif command == "poke":
            obj, index, fid, offset, byte = _numbers(args, 5)
            panel.poke(obj, index, fid, offset, byte)
            print(peek_text(panel, obj, index, fid))
        elif command == "bit":
            obj, index, fid, offset, bit = _numbers(args, 5)
            panel.toggle_bit(obj, index, fid, offset, bit)
            print(peek_text(panel, obj, index, fid))
        elif command == "unpoke":
            key = tuple(_numbers(args, 3)) if args else None
            panel.unpoke(key)
            print("Overrides removed" + ("" if key else " (all)"))
        elif command == "event":
            if len(args) not in (2, 3):
                raise ValueError("needs MAJOR MINOR [AREA]")
            number = panel.log_event(*(_number(a) for a in args))
            print(f"Event {number:#x} logged: code {args[0]} sub {args[1]}")
        elif command == "help":
            print(HELP)
        elif command in ("quit", "exit"):
            return False
        else:
            print(f"Unknown command {command!r}. {HELP}")
    except (IndexError, KeyError, ValueError) as e:
        print(f"{line.strip()!r}: {e} (help lists the commands)")
    except Exception:
        # A mistyped command must not stop the emulator
        logger.exception("command %r failed", line.strip())
    return True


def _on(args: list[str]) -> bool:
    if not args or args[0].lower() == "on":
        return True
    if args[0].lower() == "off":
        return False
    raise ValueError(f"expected on or off, got {args[0]!r}")


def troubles_text(panel: Panel) -> str:
    active = set(panel.active_troubles())
    return "\n".join(
        f"  {'*' if t.name in active else ' '}{' ' if t.confirmed else '?'} "
        f"{t.name:18s} byte {t.byte} bit {t.bit}  {t.text}"
        for t in TROUBLES
    )


def _number(text: str) -> int:
    return int(text, 0)


def _numbers(args: list[str], count: int) -> list[int]:
    if len(args) != count:
        raise ValueError(f"needs {count} numbers, got {len(args)}")
    return [_number(arg) for arg in args]


def peek_text(panel: Panel, obj: int, index: int, fid: int) -> str:
    value = panel.value(obj, index, fid)
    if value is None:
        return f"0x{obj:04x} #{index} f{fid}: unknown (the read answers an error)"
    forced = panel.overrides.get((obj, index, fid), {})
    cells = [f"{b:02x}{'*' if i in forced else ' '}" for i, b in enumerate(value)]
    lines = [f"0x{obj:04x} #{index} f{fid}: {len(value)} bytes"]
    for start in range(0, len(cells), 16):
        lines.append(f"  {start:3d}: " + " ".join(cells[start : start + 16]))
    return "\n".join(lines)


def reads_text(panel: Panel, seconds: float) -> str:
    now = panel.clock()
    recent = sorted(
        ((last, key, count) for key, (count, last) in panel.reads.items() if now - last <= seconds),
        reverse=True,
    )
    if not recent:
        return f"Nothing read in the last {seconds:g} s"
    return "\n".join(
        f"  0x{obj:04x} #{index:<3d} f{fid:<3d} {count:5d} reads, last {now - last:4.0f} s ago"
        + ("  (overridden)" if (obj, index, fid) in panel.overrides else "")
        for last, (obj, index, fid), count in recent
    )


async def console(panel: Panel, state_path: Path | None) -> None:
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader()
    await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), sys.stdin)
    print(HELP)
    while line := await reader.readline():
        if not run_command(panel, line.decode(errors="replace"), state_path):
            return
    await asyncio.Event().wait()  # stdin closed: keep serving


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, help="state file from mg6250-emulator-import")
    parser.add_argument("--password", default="admin", help="PC password (default: admin)")
    parser.add_argument("--username", help="accepted login name (default: any)")
    parser.add_argument(
        "--strict-busy",
        action="store_true",
        help="answer 0x05 busy while a session is open, as the real panel does",
    )
    parser.add_argument(
        "--pty",
        nargs="?",
        const="mg6250-serial",
        metavar="LINK",
        help="virtual serial port (for Wine), with a symlink (default: ./mg6250-serial)",
    )
    parser.add_argument("--tcp", type=int, metavar="PORT", help="TCP bridge, e.g. 6638 (for PAI)")
    parser.add_argument("--host", default="127.0.0.1", help="TCP address (default: 127.0.0.1)")
    parser.add_argument(
        "--vbox-socket",
        metavar="PATH",
        help="VirtualBox COM port socket, e.g. /tmp/vbox-mg6250.sock",
    )
    parser.add_argument("-v", "--verbose", action="store_true")
    return parser


async def amain(args) -> None:
    state = PanelState.load(args.state) if args.state else demo_state(args.password)
    hub = Hub()
    panel = Panel(
        state,
        password=args.password,
        username=args.username,
        strict_busy=args.strict_busy,
        send=hub.send,
    )
    tasks = [asyncio.create_task(ticker(panel))]
    if args.pty:
        tasks.append(asyncio.create_task(run_pty(panel, hub, args.pty)))
    if args.tcp:
        tasks.append(asyncio.create_task(run_tcp(panel, hub, args.host, args.tcp)))
    if args.vbox_socket:
        tasks.append(asyncio.create_task(run_vbox(panel, hub, args.vbox_socket)))
    console_task = asyncio.create_task(console(panel, args.state))
    done, _ = await asyncio.wait([console_task, *tasks], return_when=asyncio.FIRST_COMPLETED)
    for task in done:
        if not task.cancelled() and task.exception() is not None:
            logger.error("stopping: %r", task.exception(), exc_info=task.exception())
    for task in [console_task, *tasks]:
        task.cancel()
    await asyncio.gather(console_task, *tasks, return_exceptions=True)


def main(argv=None):
    args = build_parser().parse_args(argv)
    if not (args.pty or args.tcp or args.vbox_socket):
        args.pty = "mg6250-serial"
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(message)s",
        datefmt="%H:%M:%S",
    )
    try:
        asyncio.run(amain(args))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
