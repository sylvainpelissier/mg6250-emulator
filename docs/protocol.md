# MG6250 serial protocol

What the emulator implements, as observed between BabyWare and an MG6250 (firmware 1.25)
on its serial port, 57600 baud. Things marked *provisional* come from few observations.

## Frames

```text
frame = DE | command (LE16) | length (LE16) | lenA | lenB | [A] [B] | session id | payload | CRC16 (LE)
```

- `length` counts the whole frame, CRC included. `lenA` and `lenB` have always been 0.
- CRC-16/MODBUS (init `0xFFFF`, polynomial `0xA001`) over everything before it.
- Session id: `01` and `02` for the two identify requests, `02` for a login, `01` for a
  logout, then the login's *selector* for every data frame.

| Command | Use |
|---|---|
| `0x00` | Identify. Session 1 answers the panel's info (product, firmware, serial at bytes 8-11 of the payload), session 2 a list of values that includes the supported services. |
| `0x01` | Login (session 2) and logout (session 1) |
| `0x24` | Encrypted data |

PAI starts with the older 37-byte identify (`72 ...`, checksum = sum of the first 36
bytes), which the panel answers in plaintext. BabyWare does not send it.

## Encryption

AES-256-ECB, with each 16-byte block transposed (the AES state is kept by rows), and the
key padded to 32 bytes with `0xEE`. Data is padded with `0xEE` too. This is the same
cipher as PAI's `paradox/lib/crypto.py`.

## Login and logout

```text
login   = 5a 01 01 | client field (8) | password length | credential (32) | 02 00 01 00 | user length | user
reply   = status | AES_pcpassword(selector | mode | session key (16) | 01 12 00 00 00 | user label (16) | 00 00)
logout  = selector | mode
reply   = 00 | selector | mode
```

- The credential is the PC password, padded to 32 bytes with `0xEE`, encrypted with
  itself as the key. The client field is not checked by the panel.
- The panel encrypts 48 bytes but sends 47, so the last block of the reply cannot be
  decrypted. The selector, mode and session key are intact.
- Status: `00` accepted, `05` busy (a session is still open: the panel stays busy until a
  logout), `83` unknown user, `84` wrong password.
- Selector, mode and key change at every login.

## Data frames (`0x24`)

```text
payload = mode | AES_key(header) | has data | pad count | AES_key(data)
header  = tid (LE16) | fragment (LE16) | kind | service | 00 | selector | mode | EE x7
```

- Kind `0x40` data, `0x80` ack (has data = 0 ends the payload), `0x88` the client's ack of
  a reply it already acked.
- Fragment bit 15 marks the last fragment of a message. Every data fragment is acked by
  the other side. A reply that is not acked is sent again after about 2 s.
- The panel fills each fragment with up to 224 bytes of data (14 AES blocks). Reply
  fragments are numbered across the request's fragments of the same tid.
- The tid is 16 bits: 255 is followed by 256.
- BabyWare runs transactions side by side (an event log read between the fragments of an
  object read), so all state is per tid.
- The panel's pad count is one more than the `0xEE` bytes it sends: parse the records by
  their own length.

| Service | Use |
|---|---|
| `0x17` | Objects: read and write |
| `0x18` | Control: arm, disarm, bypass, outputs |
| `0x1a` | Programming session around writes |
| `0x22` | Event log |

## Objects (service `0x17`)

```text
record      = op | len | object (BE16) | index (BE16) | ...
read req    = ... | 00 | (field, 00)...
read reply  = ... | status (2) | (field | status | length BE16 | value)...
write req   = ... | 00 | (field | length BE16 | value)...
write reply = ... | status (2) | (field | 00 00)...
```

Op `00` read, `01` write, `05` clock write. An object that does not fit in a fragment is
split between two fields and goes on in a new record of the next fragment.

| Object | What | Fields known |
|---|---|---|
| `0x01` | Zone (1-64) | f0 device and definition (byte 2: zone definition, byte 3: partitions), f1 label (16 B) |
| `0x05` | PGM output (1-8) | f1 label |
| `0x07` | User (1-16) | f1 label, f4 code |
| `0x09` / `0x0b` / `0x0d` | Keypad / repeater / siren (1-4) | f0 serial, f1 label |
| `0x17` | System settings | f1 option sections from [2000], one byte each (option 1 = bit 0); f3 entry and exit delay sounds |
| `0x19` | Installer / PC login | f1 installer code, f3 login name and PC password (16 B each, cleartext) |
| `0x1a` | Area (1-2) | f1 byte 0 exit delay (s), f2 label |
| `0x1c` | System | f1 byte 0 change counter: moves on every status change, so clients re-read the status objects when it does |
| `0x1e` | Zone status (1-64) | f0 byte 0: `01` open, `02` tamper, `04` in alarm, `08` low battery, `20` bypassed; byte 1: `04` exit delay (partition 1), `10` in alarm, `20` alarm memory; byte 2: `04` exit delay (partition 2) |
| `0x24` | Clock and troubles | f0 system troubles (9 B of bits, see `troubles.py`); f1 date (century, year, month, day, hour, minute); f2 battery and AC voltage, about 0.08 V per step |
| `0x25` | Partition status (1-2) | f0 byte 0: bits 0-1 arm mode (1 stay, 2 sleep, 3 full), `04` armed, `70` alarm; byte 1: `02` alarm memory, `10` armed with an open zone; byte 2: `01` exit delay, `40` alarm |

Zone open and close are not saved in the event log: clients poll the change counter.

## Control (service `0x18`)

```text
request = type | ff 00 00 00 00 00 | panel serial (4) | action | target | 00 01 00 00 00
reply   = type | ff 00 00 00 00 00 | panel serial (4) | 00 00 00
```

| Type | Target | Actions |
|---|---|---|
| `00` | Partition | `10` disarm, `11` stay, `12` sleep, `13` full arm (`15`-`17` the same with StayD, `14` StayD off: provisional) |
| `01` | Zone | `01` bypass, `00` clear bypass |
| `03` | PGM output | `01` off, `02` on, `03` release |

A disarm from the PC does not move the change counter; an arm does.

## Programming session (service `0x1a`)

BabyWare wraps every write in `00 000000 ffffffff 3c00` (begin, with a 60 s timeout) and
`01 000000 ffffffff` (end). The panel echoes the first 8 bytes and a 2-byte status.

## Event log (service `0x22`)

```text
range request 01: 00 01 01 | first | ff ff ff ff
range reply   01: 5 status bytes | first | last | count
read request  00: 00 01 01 | first | last | 00 00 00 00
read reply    00: 5 status bytes | first | last | count | events (5 per fragment)
event (36 B)    = number | 1f | code | sub-code | area | century year month day hour minute
                  | 5 unknown | label type | label (16)
```

Numbers are LE32. Label type: 1 system, 2 zone, 5 user. The code and sub-code are the
event numbers of the MG6250 programming guide's saved event tables, for example 47 zone in
alarm, 49 zone restore, 55 new trouble, 56 trouble restore, 54 special (2 software log on,
3 log out). Op `02` returns a 16-byte value whose meaning is unknown.
