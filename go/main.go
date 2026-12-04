// gcpaudit : audit de configuration de sécurité Google Cloud, en lecture seule (portage Go, sans dépendance).
package main

import (
	"os"

	"gcpaudit/internal/cli"
)

func main() { os.Exit(cli.Main(os.Args[1:])) }
