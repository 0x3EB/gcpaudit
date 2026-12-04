"""Valeurs de référence de lifecycle_test.go, calculées par gcpaudit/lifecycle.py.
Usage (depuis la racine du projet) : python3 go/internal/lifecycle/testdata/gen_ref.py"""
import datetime as dt
import json
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
sys.path.insert(0, ROOT)
from gcpaudit import lifecycle as L  # noqa: E402

NAMES = ["debian-11", "debian-11\n", "debian-11-bullseye-v20240110", "debian-110", "debian-12-bookworm-v1",
         "debian-10-buster", "centos-7-v2024", "centos-stream-8-v1", "centos-stream-9-v1", "rhel-7-9-v1", "rhel-8-v1",
         "rhel-80", "ubuntu-2004-focal-v1", "ubuntu-minimal-2204-jammy-v1", "ubuntu-pro-1804-bionic",
         "ubuntu-2404-noble", "windows-server-2012-r2-dc", "windows-server-2016-dc", "windows-server-2022-dc",
         "sles-12-sp5-v1", "sles-15", "cos-stable-109-17800-66-1", "cos-arm64-lts-117-18613-0-1", "cos-121-18867-0-1",
         "cos-125-1", "", "DEBIAN-11", "projects/debian-cloud/global/images/debian-11-bullseye-v20240110"]
SQL = ["MYSQL_5_7", "MYSQL_8_0", "MYSQL_8_0_31", "MYSQL_8_4", "POSTGRES_13", "POSTGRES_130",
       "SQLSERVER_2019_STANDARD", "SQLSERVER_2019", "POSTGRES_17", ""]
DAYS = ["2026-12-04", "2026-12-05", "2027-06-02", "2027-06-03", "2024-01-30", "2036-01-06"]
ITEMS = [["Debian 11", "2026-08-31"], ["PHP 8.2", "2026-12-31"], ["Go 1.26", "2027-02-01"], ["PHP 8.2", "2026-12-31"],
         ["A", "2027-02-01"], ["Loin", "2027-06-03"], ["Limite", "2027-06-02"], ["Aujourd'hui", "2026-12-04"]]


class C:
    now = dt.datetime(2026, 12, 4, 23, 59, 30, tzinfo=dt.timezone.utc)  # même instant que lifecycle_test.go


def main():
    c = C()
    os_cases = []
    for n in NAMES:
        r = L.os_image(n)
        os_cases.append({"name": n, "ok": r is not None, "label": r[0] if r else "", "date": r[1] if r else ""})
    sql = [{"v": v, "ok": L.cloudsql_date(v) is not None, "date": L.cloudsql_date(v) or ""} for v in SQL]
    days = [{"d": d, "n": L.days_until(c, d)} for d in DAYS]
    note = L.soon_note(c, [tuple(i) for i in ITEMS])
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ref.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump({"os": os_cases, "sql": sql, "days": days, "items": ITEMS, "note": note}, f, ensure_ascii=False,
                  indent=1)
    print(f"{len(os_cases)} images, {len(sql)} versions, {len(days)} dates -> {out}")


if __name__ == "__main__":
    main()
