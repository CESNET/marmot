#!/usr/bin/env python3
"""Writes the table of vendors that the Devices view of luci-app-marmot shows.

Reads the MA-L list of the IEEE (https://standards-oui.ieee.org/oui/oui.csv) and keeps the
prefixes of a curated list of common vendors. The output is {"v": [names], "p": {"aabbcc": i}},
where i is the index of the vendor in v.

Usage: gen-oui.py oui.csv luci-app-marmot/htdocs/luci-static/resources/marmot/oui.json
"""

import csv
import json
import re
import sys

# Display name and the pattern of the registered organisation names (anchored, ignoring case).
VENDORS = [
    ("Apple", r"Apple,? Inc"),
    ("Samsung", r"Samsung Electronics"),
    ("Google", r"Google\b"),
    ("Amazon", r"Amazon Technologies|Blink by Amazon|Amazon\.com"),
    ("Raspberry Pi", r"Raspberry Pi\b"),
    ("Espressif", r"Espressif\b"),
    ("TP-Link", r"TP-Link\b"),
    ("Ubiquiti", r"Ubiquiti\b"),
    ("Cisco", r"Cisco\b"),
    ("HP", r"HP Inc\b|Hewlett Packard$"),
    ("HPE", r"Hewlett Packard Enterprise"),
    ("Dell", r"Dell (Inc|EMC|Technologies)\b|Dell$"),
    ("Intel", r"Intel (Corporate|Corporation)\b"),
    ("Lenovo", r"Lenovo\b"),
    ("Xiaomi", r"(Beijing )?Xiaomi\b"),
    ("Huawei", r"Huawei (Technologies|Device)\b"),
    ("Sonos", r"Sonos,? Inc"),
    ("Synology", r"Synology\b"),
    ("Microsoft", r"Microsoft\b"),
    ("LG", r"LG Electronics"),
    ("Sony", r"Sony (Corporation|Interactive|Home|Visual|Video|Imaging|Computer)"),
    ("Nintendo", r"Nintendo\b"),
    ("AVM", r"AVM (GmbH|Audiovisuelles)"),
    ("Netgear", r"NETGEAR\b"),
    ("ASUS", r"ASUSTek\b|Asus Network"),
    ("MikroTik", r"Routerboard\.com"),
    ("Brother", r"Brother Industries"),
    ("Canon", r"Canon\b"),
    ("Epson", r"Seiko Epson"),
    ("Signify", r"Philips Lighting|Signify\b"),
    ("Tuya", r"Tuya\b"),
    ("Shelly", r"Shelly Europe|Allterco\b"),
    ("Hikvision", r"Hangzhou Hikvision"),
    ("Dahua", r"Zhejiang Dahua"),
    ("Xerox", r"Xerox Corporation"),
    ("Ricoh", r"Ricoh Company"),
    ("Kyocera", r"Kyocera\b"),
    ("Zyxel", r"Zyxel\b"),
    ("D-Link", r"D-Link\b"),
    ("Murata", r"Murata Manufacturing"),
    ("Liteon", r"Lite-?on\b(?! clean)"),
    ("AzureWave", r"AzureWave\b"),
]


def main(source: str, target: str) -> None:
    patterns = [
        (re.compile(pattern, re.IGNORECASE), index) for index, (_, pattern) in enumerate(VENDORS)
    ]
    prefixes = {}
    with open(source, newline="", encoding="utf-8") as file:
        for row in csv.DictReader(file):
            if row["Registry"] != "MA-L":
                continue
            organisation = row["Organization Name"].strip()
            for pattern, index in patterns:
                if pattern.match(organisation):
                    prefixes[row["Assignment"].lower()] = index
                    break
    table = {"v": [name for name, _ in VENDORS], "p": dict(sorted(prefixes.items()))}
    with open(target, "w", encoding="utf-8") as file:
        json.dump(table, file, separators=(",", ":"))
        file.write("\n")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
