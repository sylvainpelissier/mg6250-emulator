"""The panel's troubles, as BabyWare shows them.

System troubles are bits of object 0x24 field 0 (9 bytes, read at every poll). Found by
setting bits in the emulator and watching BabyWare, then checked against BabyWare's
own table of trouble texts (one `case` on a trouble code, in this order). `confirmed`
means BabyWare showed that text for that bit; the others are placed by that order.

Zone troubles are bits of byte 0 of the zone status (object 0x1e).
"""

from dataclasses import dataclass

OBJ_TROUBLES = 0x0024
TROUBLES_INDEX, TROUBLES_FIELD, TROUBLES_LEN = 1, 0, 9

# Zone status byte 0
ZONE_TAMPER = 0x02
ZONE_LOW_BATTERY = 0x08

# Saved events (programming guide, table 12)
EV_TROUBLE, EV_TROUBLE_RESTORE = 55, 56
EV_ZONE_TAMPER, EV_ZONE_TAMPER_RESTORE = 57, 58
EV_ZONE_LOW_BATTERY, EV_ZONE_LOW_BATTERY_RESTORE = 59, 60
# Sub-events of 55/56 used here: the guide's list is shorter than the status bits
SUB_PHONE_LINE, SUB_AC, SUB_BATTERY, SUB_TIMER, SUB_CONSOLE_TAMPER, SUB_RF_JAM = range(6)
SUB_GSM_NO_SERVICE, SUB_IP_NO_SERVICE = 6, 8
SUB_FAIL_CENTRAL, SUB_FAIL_PERSONAL = 11, 12


@dataclass(frozen=True)
class Trouble:
    name: str
    byte: int
    bit: int
    text: str  # as BabyWare shows it
    confirmed: bool = False
    event: int | None = None  # sub-event of 55/56, when the guide has one

    @property
    def mask(self) -> int:
        return 1 << self.bit


def _t(name, byte, bit, text, confirmed=False, event=None):
    return Trouble(name, byte, bit, text, confirmed, event)


TROUBLES = [
    *(
        # 0xff showed all 8; the order of the bits is not checked
        _t(f"personal_{n}", 0, n - 1, f"Fail to communicate to personnal channel {n}",
           event=SUB_FAIL_PERSONAL)
        for n in range(1, 9)
    ),
    # BabyWare has no "Path 4" text; bit 2 showed path 2
    *(
        _t(f"path_{n}", 1, n, f"Fail to communicate CSTN Path {n}", confirmed=n == 2,
           event=SUB_FAIL_CENTRAL)
        for n in range(1, 4)
    ),
    _t("gprs_1", 2, 0, "Fail to communicate CSTN Channel GPRS 1", True, SUB_FAIL_CENTRAL),
    _t("gprs_2", 2, 1, "Fail to communicate CSTN Channel GPRS 2", event=SUB_FAIL_CENTRAL),
    _t("ip_1", 2, 2, "Fail to communicate CSTN Channel IP 1", event=SUB_FAIL_CENTRAL),
    _t("ip_2", 2, 3, "Fail to communicate CSTN Channel IP 2", event=SUB_FAIL_CENTRAL),
    _t("land_1", 2, 4, "Fail to communicate CSTN Channel Land 1", True, SUB_FAIL_CENTRAL),
    _t("land_2", 2, 5, "Fail to communicate CSTN Channel Land 2", event=SUB_FAIL_CENTRAL),
    _t("gsm_1", 2, 6, "Fail to communicate CSTN Channel GSM 1", event=SUB_FAIL_CENTRAL),
    _t("gsm_2", 2, 7, "Fail to communicate CSTN Channel GSM 2", True, SUB_FAIL_CENTRAL),
    _t("land_line", 3, 0, "Land Line no service", True, SUB_PHONE_LINE),
    _t("time_lost", 3, 1, "Time lost", True, SUB_TIMER),
    _t("no_battery", 3, 2, "Console No Battery", True, SUB_BATTERY),
    _t("low_battery", 3, 3, "Console Low Battery", True, SUB_BATTERY),
    _t("ac_failure", 3, 4, "Console AC Failure", True, SUB_AC),
    _t("console_tamper", 3, 5, "Console Tamper", True, SUB_CONSOLE_TAMPER),
    _t("ac_overload", 3, 6, "Console AC Overload", True),
    _t("rf_tamper", 4, 0, "Global RF Tamper"),
    _t("rf_power", 4, 1, "Global RF Power Failure"),
    _t("rf_low_battery", 4, 2, "Global RF Low Battery"),
    _t("rf_supervision", 4, 3, "Global RF Supervision Lost"),
    _t("rf_interference", 4, 4, "RF Interference", True, SUB_RF_JAM),
    _t("gsm_module", 5, 0, "GSM Missing Module", True),
    _t("sim_1", 5, 1, "GSM Missing SIM Card 1"),
    _t("sim_2", 5, 2, "GSM Missing SIM Card 2"),
    _t("gprs_no_service", 5, 4, "GPRS No Service"),
    _t("ip_module", 6, 0, "IP Missing Module", True),
    _t("internal_landline", 7, 0, "Internal Landline No Service", True, SUB_PHONE_LINE),
    _t("internal_gsm", 7, 1, "Internal GSM No Service", event=SUB_GSM_NO_SERVICE),
    _t("internal_gprs", 7, 2, "Internal GPRS No Service"),
    _t("internal_ip", 7, 3, "Internal IP No Service", event=SUB_IP_NO_SERVICE),
]
BY_NAME = {t.name: t for t in TROUBLES}
