"""Calendriers de fin de support (relevé du 2026-12-04 sur la documentation Google Cloud) : les contrôles comparent
ces dates à la date de collecte, et signalent en note les fins de support à moins de 180 jours.

Sources :
  * Cloud Run functions : https://docs.cloud.google.com/functions/docs/runtime-support (date de dépréciation) ;
  * App Engine standard : https://docs.cloud.google.com/appengine/docs/standard/lifecycle/support-schedule
    (date de fin de support) ;
  * Cloud SQL : https://docs.cloud.google.com/sql/docs/db-versions (début du support étendu payant = fin du support
    standard ; SQL Server : fin du support étendu Microsoft) ;
  * images Compute Engine : fin de support de l'éditeur (Debian LTS, Canonical, Red Hat, Microsoft, SUSE) et
    politique Container-Optimized OS (26 mois par jalon LTS) ;
  dates données au mois par l'éditeur : premier jour du mois.
"""
from __future__ import annotations

import datetime as dt
import re

SOON_DAYS = 180

# Cloud Run functions : date de dépréciation du runtime
FUNCTIONS_RUNTIMES = {
    "nodejs6": "2019-04-17", "nodejs8": "2020-06-05", "nodejs10": "2024-01-30", "nodejs12": "2024-01-30",
    "nodejs14": "2024-01-30", "nodejs16": "2024-01-30", "nodejs18": "2025-04-30", "nodejs20": "2026-04-30",
    "nodejs22": "2027-04-30", "nodejs24": "2028-04-30", "nodejs26": "2029-04-30",
    "python37": "2024-01-30", "python38": "2024-10-14", "python39": "2025-10-05", "python310": "2026-10-04",
    "python311": "2027-10-24", "python312": "2028-10-02", "python313": "2029-10-10", "python314": "2030-10-10",
    "python315": "2031-10-10",
    "go111": "2020-08-05", "go113": "2024-01-30", "go116": "2024-01-30", "go118": "2024-01-30", "go119": "2024-04-30",
    "go120": "2024-05-01", "go121": "2025-09-03", "go122": "2026-01-28", "go123": "2026-02-21", "go124": "2026-09-02",
    "go125": "2026-10-01", "go126": "2027-02-01", "go127": "2027-08-01",
    "java11": "2024-10-31", "java17": "2027-10-01", "java21": "2031-09-01", "java25": "2031-10-01",
    "ruby26": "2024-01-30", "ruby27": "2024-01-30", "ruby30": "2024-03-31", "ruby32": "2026-03-31",
    "ruby33": "2027-03-31", "ruby34": "2028-03-31", "ruby40": "2029-03-31",
    "php74": "2024-01-30", "php81": "2025-12-31", "php82": "2026-12-31", "php83": "2027-12-31", "php84": "2028-12-31",
    "php85": "2029-12-31",
    "dotnet3": "2024-01-30", "dotnet6": "2024-11-12", "dotnet8": "2026-11-10", "dotnet10": "2028-11-14",
}

# App Engine standard : date de fin de support du runtime
APPENGINE_RUNTIMES = {
    "go111": "2024-01-30", "go112": "2024-01-30", "go113": "2024-01-30", "go114": "2024-01-30", "go115": "2024-01-30",
    "go116": "2024-01-30", "go118": "2024-01-30", "go119": "2024-04-30", "go120": "2024-11-01", "go121": "2026-03-03",
    "go122": "2026-07-28", "go123": "2026-08-21", "go124": "2027-03-02", "go125": "2027-03-02", "go126": "2027-02-01",
    "go127": "2027-08-01",
    "java8": "2024-01-31", "java11": "2024-10-31", "java17": "2027-10-01", "java21": "2031-09-01", "java25": "2031-10-01",
    "nodejs8": "2018-06-27", "nodejs10": "2024-01-30", "nodejs12": "2024-01-30", "nodejs14": "2024-01-30",
    "nodejs16": "2024-01-30", "nodejs18": "2025-04-30", "nodejs20": "2026-04-30", "nodejs22": "2027-04-30",
    "nodejs24": "2028-04-30",
    "python27": "2024-01-31", "python37": "2024-01-30", "python38": "2024-10-14", "python39": "2025-10-05",
    "python310": "2026-10-04", "python311": "2027-10-24", "python312": "2028-10-02", "python313": "2029-10-10",
    "python314": "2030-10-10",
    "php55": "2024-01-30", "php72": "2024-01-30", "php73": "2024-01-30", "php74": "2024-01-30", "php81": "2025-12-31",
    "php82": "2026-12-31", "php83": "2027-12-31", "php84": "2028-12-31", "php85": "2029-12-31",
    "ruby25": "2024-01-30", "ruby26": "2024-01-30", "ruby27": "2024-01-30", "ruby30": "2024-03-31",
    "ruby32": "2026-03-31", "ruby33": "2027-03-31", "ruby34": "2028-03-31", "ruby40": "2029-03-31",
}

# Cloud SQL : fin du support standard (début du support étendu payant) ; préfixe de databaseVersion
CLOUDSQL_VERSIONS = [
    ("MYSQL_5_6", "2025-02-01"), ("MYSQL_5_7", "2025-02-01"), ("MYSQL_8_0", "2027-01-01"),
    ("POSTGRES_9_6", "2025-02-01"), ("POSTGRES_10", "2025-02-01"), ("POSTGRES_11", "2025-02-01"),
    ("POSTGRES_12", "2025-02-01"), ("POSTGRES_13", "2026-02-01"), ("POSTGRES_14", "2027-02-01"),
    ("POSTGRES_15", "2028-02-01"), ("POSTGRES_16", "2029-02-01"), ("POSTGRES_17", "2030-02-01"),
    ("SQLSERVER_2017_", "2027-10-13"), ("SQLSERVER_2019_", "2030-01-08"), ("SQLSERVER_2022_", "2033-01-11"),
    ("SQLSERVER_2025_", "2036-01-06"),
]

# Images Compute Engine (nom de l'image source) : (motif, système, fin de support de l'éditeur)
OS_IMAGES = [
    (re.compile(r"debian-(8|9|10)(-|\Z)"), "Debian ≤ 10", "2024-06-30"),
    (re.compile(r"debian-11(-|\Z)"), "Debian 11 (fin du support LTS)", "2026-08-31"),
    (re.compile(r"debian-12(-|\Z)"), "Debian 12 (fin du support LTS)", "2028-06-30"),
    (re.compile(r"centos-(6|7|8)(-|\Z)|centos-stream-8"), "CentOS 6/7/8, Stream 8", "2024-06-30"),
    (re.compile(r"centos-stream-9"), "CentOS Stream 9", "2027-05-31"),
    (re.compile(r"rhel-(6|7)(-|\Z)"), "RHEL 6/7 (support étendu payant au mieux)", "2024-06-30"),
    (re.compile(r"rhel-8(-|\Z)"), "RHEL 8", "2029-05-31"),
    # Ubuntu Pro : maintenance de sécurité étendue (ESM) incluse (https://ubuntu.com/about/release-cycle)
    (re.compile(r"ubuntu-pro-1404"), "Ubuntu Pro 14.04 (fin de la maintenance étendue)", "2024-04-30"),
    (re.compile(r"ubuntu-pro-1604"), "Ubuntu Pro 16.04 (fin de la maintenance étendue)", "2026-04-30"),
    (re.compile(r"ubuntu-pro-1804"), "Ubuntu Pro 18.04 (fin de la maintenance étendue)", "2028-05-31"),
    (re.compile(r"ubuntu-pro-2004"), "Ubuntu Pro 20.04 (fin de la maintenance étendue)", "2030-05-31"),
    (re.compile(r"ubuntu-pro-2204"), "Ubuntu Pro 22.04 (fin de la maintenance étendue)", "2032-04-30"),
    (re.compile(r"ubuntu-(minimal-)?(1404|1604|1804|2004)"), "Ubuntu ≤ 20.04 (support standard terminé)",
     "2025-05-31"),
    (re.compile(r"ubuntu-(minimal-)?2204"), "Ubuntu 22.04 (support standard)", "2027-04-01"),
    (re.compile(r"windows-server-(2008|2012)|windows-(2008|2012)"), "Windows Server 2008/2012", "2023-10-10"),
    (re.compile(r"windows-server-2016|windows-2016"), "Windows Server 2016", "2027-01-12"),
    (re.compile(r"sles-(11|12)(-|\Z)"), "SLES 11/12", "2024-10-31"),
    (re.compile(r"cos-(arm64-)?(stable-|beta-|dev-|lts-)?(6[0-9]|7[0-9]|8[0-9]|9[0-9]|10[0-9]|11[0-3])-"),
     "COS ≤ 113", "2026-03-01"),
    (re.compile(r"cos-(arm64-)?(stable-|beta-|dev-|lts-)?(11[4-7])-"), "COS 117", "2026-09-01"),
    (re.compile(r"cos-(arm64-)?(stable-|beta-|dev-|lts-)?(11[89]|12[01])-"), "COS 121", "2027-03-01"),
]


def today(c) -> str:
    return c.now.strftime("%Y-%m-%d")


def days_until(c, date: str) -> int:
    d = dt.date(int(date[0:4]), int(date[5:7]), int(date[8:10]))
    return (d - c.now.date()).days


def cloudsql_date(version: str):
    """Fin du support standard d'une databaseVersion. Un préfixe terminé par « _ » couvre ses éditions
    (SQLSERVER_2019_STANDARD) ; une version mineure suit sa version majeure (MYSQL_8_0_31 → MYSQL_8_0)."""
    for prefix, d in CLOUDSQL_VERSIONS:
        if version == prefix or version.startswith(prefix if prefix.endswith("_") else prefix + "_"):
            return d
    return None


def os_image(name: str):
    """(système, date) de la première règle qui correspond au nom d'image, sinon None."""
    for rx, label, d in OS_IMAGES:
        if rx.search(name):
            return label, d
    return None


def soon_note(c, items) -> list:
    """Note « fin de support à moins de 180 jours » pour [(libellé, date)] non encore échus."""
    soon = [(lab, d) for lab, d in items if 0 < days_until(c, d) <= SOON_DAYS]
    if not soon:
        return []
    return ["Fin de support dans moins de 180 jours : " + ", ".join(
        f"{lab} le {d} ({days_until(c, d)} j)" for lab, d in sorted(set(soon), key=lambda t: (t[1], t[0])))]
