// Code généré par tools/gen_from_python.py à partir du gcpaudit Python. NE PAS MODIFIER.

package lifecycle

import "regexp"

const SoonDays = 180

var FunctionsRuntimes = map[string]string{"nodejs6": "2019-04-17", "nodejs8": "2020-06-05", "nodejs10": "2024-01-30", "nodejs12": "2024-01-30", "nodejs14": "2024-01-30", "nodejs16": "2024-01-30", "nodejs18": "2025-04-30", "nodejs20": "2026-04-30", "nodejs22": "2027-04-30", "nodejs24": "2028-04-30", "nodejs26": "2029-04-30", "python37": "2024-01-30", "python38": "2024-10-14", "python39": "2025-10-05", "python310": "2026-10-04", "python311": "2027-10-24", "python312": "2028-10-02", "python313": "2029-10-10", "python314": "2030-10-10", "python315": "2031-10-10", "go111": "2020-08-05", "go113": "2024-01-30", "go116": "2024-01-30", "go118": "2024-01-30", "go119": "2024-04-30", "go120": "2024-05-01", "go121": "2025-09-03", "go122": "2026-01-28", "go123": "2026-02-21", "go124": "2026-09-02", "go125": "2026-10-01", "go126": "2027-02-01", "go127": "2027-08-01", "java11": "2024-10-31", "java17": "2027-10-01", "java21": "2031-09-01", "java25": "2031-10-01", "ruby26": "2024-01-30", "ruby27": "2024-01-30", "ruby30": "2024-03-31", "ruby32": "2026-03-31", "ruby33": "2027-03-31", "ruby34": "2028-03-31", "ruby40": "2029-03-31", "php74": "2024-01-30", "php81": "2025-12-31", "php82": "2026-12-31", "php83": "2027-12-31", "php84": "2028-12-31", "php85": "2029-12-31", "dotnet3": "2024-01-30", "dotnet6": "2024-11-12", "dotnet8": "2026-11-10", "dotnet10": "2028-11-14"}

var AppEngineRuntimes = map[string]string{"go111": "2024-01-30", "go112": "2024-01-30", "go113": "2024-01-30", "go114": "2024-01-30", "go115": "2024-01-30", "go116": "2024-01-30", "go118": "2024-01-30", "go119": "2024-04-30", "go120": "2024-11-01", "go121": "2026-03-03", "go122": "2026-07-28", "go123": "2026-08-21", "go124": "2027-03-02", "go125": "2027-03-02", "go126": "2027-02-01", "go127": "2027-08-01", "java8": "2024-01-31", "java11": "2024-10-31", "java17": "2027-10-01", "java21": "2031-09-01", "java25": "2031-10-01", "nodejs8": "2018-06-27", "nodejs10": "2024-01-30", "nodejs12": "2024-01-30", "nodejs14": "2024-01-30", "nodejs16": "2024-01-30", "nodejs18": "2025-04-30", "nodejs20": "2026-04-30", "nodejs22": "2027-04-30", "nodejs24": "2028-04-30", "python27": "2024-01-31", "python37": "2024-01-30", "python38": "2024-10-14", "python39": "2025-10-05", "python310": "2026-10-04", "python311": "2027-10-24", "python312": "2028-10-02", "python313": "2029-10-10", "python314": "2030-10-10", "php55": "2024-01-30", "php72": "2024-01-30", "php73": "2024-01-30", "php74": "2024-01-30", "php81": "2025-12-31", "php82": "2026-12-31", "php83": "2027-12-31", "php84": "2028-12-31", "php85": "2029-12-31", "ruby25": "2024-01-30", "ruby26": "2024-01-30", "ruby27": "2024-01-30", "ruby30": "2024-03-31", "ruby32": "2026-03-31", "ruby33": "2027-03-31", "ruby34": "2028-03-31", "ruby40": "2029-03-31"}

var CloudSQLVersions = [][2]string{{"MYSQL_5_6", "2025-02-01"}, {"MYSQL_5_7", "2025-02-01"}, {"MYSQL_8_0", "2027-01-01"}, {"POSTGRES_9_6", "2025-02-01"}, {"POSTGRES_10", "2025-02-01"}, {"POSTGRES_11", "2025-02-01"}, {"POSTGRES_12", "2025-02-01"}, {"POSTGRES_13", "2026-02-01"}, {"POSTGRES_14", "2027-02-01"}, {"POSTGRES_15", "2028-02-01"}, {"POSTGRES_16", "2029-02-01"}, {"POSTGRES_17", "2030-02-01"}, {"SQLSERVER_2017_", "2027-10-13"}, {"SQLSERVER_2019_", "2030-01-08"}, {"SQLSERVER_2022_", "2033-01-11"}, {"SQLSERVER_2025_", "2036-01-06"}}

var OSImages = []OSImage{
	{regexp.MustCompile("debian-(8|9|10)(-|\\z)"), "Debian ≤ 10", "2024-06-30"},
	{regexp.MustCompile("debian-11(-|\\z)"), "Debian 11 (fin du support LTS)", "2026-08-31"},
	{regexp.MustCompile("debian-12(-|\\z)"), "Debian 12 (fin du support LTS)", "2028-06-30"},
	{regexp.MustCompile("centos-(6|7|8)(-|\\z)|centos-stream-8"), "CentOS 6/7/8, Stream 8", "2024-06-30"},
	{regexp.MustCompile("centos-stream-9"), "CentOS Stream 9", "2027-05-31"},
	{regexp.MustCompile("rhel-(6|7)(-|\\z)"), "RHEL 6/7 (support étendu payant au mieux)", "2024-06-30"},
	{regexp.MustCompile("rhel-8(-|\\z)"), "RHEL 8", "2029-05-31"},
	{regexp.MustCompile("ubuntu-pro-1404"), "Ubuntu Pro 14.04 (fin de la maintenance étendue)", "2024-04-30"},
	{regexp.MustCompile("ubuntu-pro-1604"), "Ubuntu Pro 16.04 (fin de la maintenance étendue)", "2026-04-30"},
	{regexp.MustCompile("ubuntu-pro-1804"), "Ubuntu Pro 18.04 (fin de la maintenance étendue)", "2028-05-31"},
	{regexp.MustCompile("ubuntu-pro-2004"), "Ubuntu Pro 20.04 (fin de la maintenance étendue)", "2030-05-31"},
	{regexp.MustCompile("ubuntu-pro-2204"), "Ubuntu Pro 22.04 (fin de la maintenance étendue)", "2032-04-30"},
	{regexp.MustCompile("ubuntu-(minimal-)?(1404|1604|1804|2004)"), "Ubuntu ≤ 20.04 (support standard terminé)", "2025-05-31"},
	{regexp.MustCompile("ubuntu-(minimal-)?2204"), "Ubuntu 22.04 (support standard)", "2027-04-01"},
	{regexp.MustCompile("windows-server-(2008|2012)|windows-(2008|2012)"), "Windows Server 2008/2012", "2023-10-10"},
	{regexp.MustCompile("windows-server-2016|windows-2016"), "Windows Server 2016", "2027-01-12"},
	{regexp.MustCompile("sles-(11|12)(-|\\z)"), "SLES 11/12", "2024-10-31"},
	{regexp.MustCompile("cos-(arm64-)?(stable-|beta-|dev-|lts-)?(6[0-9]|7[0-9]|8[0-9]|9[0-9]|10[0-9]|11[0-3])-"), "COS ≤ 113", "2026-03-01"},
	{regexp.MustCompile("cos-(arm64-)?(stable-|beta-|dev-|lts-)?(11[4-7])-"), "COS 117", "2026-09-01"},
	{regexp.MustCompile("cos-(arm64-)?(stable-|beta-|dev-|lts-)?(11[89]|12[01])-"), "COS 121", "2027-03-01"},
}
