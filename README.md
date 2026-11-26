# MG6250 emulator

Emulates a Paradox MG6250 alarm panel on a virtual serial port, a TCP port or a
VirtualBox COM port socket, so that BabyWare or [PAI](https://github.com/ParadoxAlarmInterface/pai)
can connect to it without a real panel. It speaks the panel's serial protocol (see
[docs/protocol.md](docs/protocol.md)): identify, encrypted login and logout, objects,
control, programming sessions and the event log.

It only does what has been decoded. Anything else is logged as a warning, which is also
a good way of finding what BabyWare asks for.

This project is not affiliated with or endorsed by Paradox. It is the result of
interoperability work on the serial protocol, for testing and research.

## Install

Needs Python 3.11+ and [uv](https://docs.astral.sh/uv/) (or pip):

```bash
uv sync
uv run mg6250-emulator --help
```

## A panel's data

Without a state file, the emulator runs a made-up panel with 5 named zones and the PC
password `admin`. To emulate a real panel, build the state from packet captures of a
BabyWare session with it (USB captures with usbmon, or TCP captures of a serial-to-network
bridge on port 6638). The importer needs `tshark` (Wireshark):

```bash
uv run mg6250-emulator-import captures/*.pcapng -o panel-state.json --password <PC password>
```

Add `--key <hex>` for captures that do not contain their login. Captures are read oldest
first, and the last value seen wins.

**The state file holds the panel's user codes and PC password.** It is created owner-only
and ignored by git: do not share it.

## Connecting

```bash
uv run mg6250-emulator --state panel-state.json --vbox-socket /tmp/vbox-mg6250.sock
```

| Client | Emulator option | Client side |
|---|---|---|
| BabyWare in a VirtualBox VM | `--vbox-socket /tmp/vbox-mg6250.sock` | `VBoxManage controlvm "<vm name>" changeuartmode1 server /tmp/vbox-mg6250.sock` |
| BabyWare under Wine | `--pty mg6250-serial` | `ln -sf $PWD/mg6250-serial ~/.wine/dosdevices/com1`, after launching BabyWare |
| PAI, or anything on TCP | `--tcp 6638` | `IP_CONNECTION_HOST = '127.0.0.1'`, `IP_CONNECTION_PORT = 6638`, `IP_CONNECTION_BARE = True` |

VirtualBox refuses a pseudo-terminal as a serial device, hence the socket. In BabyWare,
use a serial connection on COM1 and the PC password.

## Playing with it

Type commands in the emulator's terminal:

```text
open 6          zone 6 opens (arms an alarm if the partition is armed)
close 6
arm / arm stay / arm sleep / disarm      from the "keypad"
status
events 10
clock -30       move the panel clock by 30 minutes (to test a time sync)
save            write the state file (settings written by BabyWare, new events)
```

## Troubles

```text
troubles                  all trouble names: * active, ? bit placed but not confirmed
trouble ac_failure        set a system trouble (event 55 in the log)
trouble ac_failure off    restore it (event 56)
tamper 5 / tamper 5 off   zone 5 tampered / restored (events 57 / 58)
lowbatt 5 / lowbatt 5 off zone 5 low battery / restored (events 59 / 60)
```

System troubles are the bits of object `0x24` field 0, listed with their bit in
[troubles.py](src/mg6250_emulator/troubles.py). They start from the state file and `save`
keeps them. Zone tamper and low battery are bits `02` and `08` of the zone status. The
bits were found by setting them and watching BabyWare, and placed by the order of
BabyWare's own trouble table; the ones BabyWare was not seen to show are marked `?`. A
trouble logs an event only when the programming guide's event 55 has a matching
sub-event, and nothing else follows from it: no alarm on a tamper, whatever the tamper
recognition setting.

## Finding what an undecoded byte means

To find where the panel keeps something, change the bytes BabyWare reads and watch what
BabyWare shows. Numbers are decimal or `0x` hex, and the changes are never written to the
state file.

```text
reads                     what BabyWare read in the last 60 s (reads 300: 5 minutes)
peek 0x1c 1 0             object 0x1c, index 1, field 0 as answered now (* = changed)
poke 0x1c 1 0 4 0x01      set byte 4 of it to 01
bit 0x1c 1 0 4 7          toggle bit 7 of byte 4
unpoke 0x1c 1 0           undo the changes of that field; unpoke alone undoes all
event 57 5                add an event to the log (zone 5 tampered)
```

Each change also moves the change counter, so BabyWare and PAI read the status objects
again. BabyWare reads object `0x1c` fields 0 and 1 every 20 s: wait for the next read
(`reads` shows when the last one was) before deciding a byte does nothing. Byte 0 of
field 1 is the change counter itself, so leave it alone. BabyWare shows poked values
after a Refresh.

## What differs from the real panel

- **Busy:** a new login replaces the open session. Use `--strict-busy` for the real
  behaviour, where the panel answers `0x05` until a logout.
- **Entry delay, siren:** not decoded, so not emulated. An entry zone triggers the alarm
  at once. A bypassed zone shows bit `0x20` in its status, as on the real panel.
- **Outputs:** on, off and release are accepted and shown by `status`, but no output
  state is reported, as PAI does not read one.
- **Keypad full arm:** logs no event (the event for it is not decoded).
- **Settings:** stored and returned, but they change nothing else, except the area's exit
  delay. Object `0x19`'s PC password is not used for the login: use `--password`.
- **No account check:** anything that sends the PC password connects.

## Tests

```bash
uv run --group dev pytest
```
