package main

import (
	"fmt"
	"io"
	"os"
)

// Version is set at build time via -ldflags="-X main.Version=..." or defaults to 1.0.0.
var Version = "1.0.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		writeUsage(stderr)
		return 3
	}
	switch args[0] {
	case "--help", "-h", "help":
		writeUsage(stdout)
		return 0
	case "--version", "-v", "version":
		fmt.Fprintf(stdout, "tier0-drift %s\n", Version)
		return 0
	case "diff":
		return runDiff(args[1:], stdout, stderr)
	case "audit-membership":
		return runMembershipAudit(args[1:], stdout, stderr)
	default:
		writeUsage(stderr)
		return 3
	}
}

func writeUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  tier0-drift diff --baseline FILE --current FILE [--max-depth 5] [--tier0-sid SID] [--events FILE --since TIME --until TIME] [--format text|json]")
	fmt.Fprintln(w, "  tier0-drift audit-membership --baseline FILE --current FILE --group-sid SID [--source member|memberof] [--events FILE --since TIME --until TIME] [--format text|json]")
	fmt.Fprintln(w, "  tier0-drift version")
}
