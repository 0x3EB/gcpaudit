// Package lifecycle : calendriers de fin de support (portage de gcpaudit/lifecycle.py ; tables générées :
// lifecycle_gen.go). Les contrôles comparent ces dates à la date de collecte.
package lifecycle

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// OSImage : motif de nom d'image, système, date de fin de support.
type OSImage struct {
	Re          *regexp.Regexp
	Label, Date string
}

// Today : date de collecte AAAA-MM-JJ (UTC).
func Today(now time.Time) string { return now.UTC().Format("2006-01-02") }

// DaysUntil : (date - date de collecte).days.
func DaysUntil(now time.Time, date string) int {
	y, _ := strconv.Atoi(date[0:4])
	m, _ := strconv.Atoi(date[5:7])
	d, _ := strconv.Atoi(date[8:10])
	t := time.Date(y, time.Month(m), d, 0, 0, 0, 0, time.UTC)
	n := now.UTC()
	today := time.Date(n.Year(), n.Month(), n.Day(), 0, 0, 0, 0, time.UTC)
	return int(t.Sub(today).Hours() / 24)
}

// CloudSQLDate : fin du support standard d'une databaseVersion. Un préfixe terminé par « _ » couvre ses éditions
// (SQLSERVER_2019_STANDARD) ; une version mineure suit sa version majeure (MYSQL_8_0_31 → MYSQL_8_0).
func CloudSQLDate(version string) (string, bool) {
	for _, kv := range CloudSQLVersions {
		prefix, d := kv[0], kv[1]
		p := prefix
		if !strings.HasSuffix(p, "_") {
			p += "_"
		}
		if version == prefix || strings.HasPrefix(version, p) {
			return d, true
		}
	}
	return "", false
}

// OSImageFor : (système, date) de la première règle qui correspond au nom d'image.
func OSImageFor(name string) (string, string, bool) {
	for _, r := range OSImages {
		if r.Re.MatchString(name) {
			return r.Label, r.Date, true
		}
	}
	return "", "", false
}

// SoonNote : note « fin de support dans moins de 180 jours » pour [(libellé, date)] non encore échus.
func SoonNote(now time.Time, items [][2]string) []string {
	seen := map[[2]string]bool{}
	var soon [][2]string
	for _, it := range items {
		n := DaysUntil(now, it[1])
		if n > 0 && n <= SoonDays && !seen[it] {
			seen[it] = true
			soon = append(soon, it)
		}
	}
	if len(soon) == 0 {
		return nil
	}
	sort.Slice(soon, func(a, b int) bool {
		if soon[a][1] != soon[b][1] {
			return soon[a][1] < soon[b][1]
		}
		return soon[a][0] < soon[b][0]
	})
	parts := make([]string, len(soon))
	for i, it := range soon {
		parts[i] = fmt.Sprintf("%s le %s (%d j)", it[0], it[1], DaysUntil(now, it[1]))
	}
	return []string{"Fin de support dans moins de 180 jours : " + strings.Join(parts, ", ")}
}
