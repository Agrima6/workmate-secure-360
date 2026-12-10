package main

// Security-setting checks. The two scripts are also used by the server's no-install option.

import (
	_ "embed"
	"encoding/json"
	"runtime"
)

//go:embed checks_windows.ps1
var psChecks string

//go:embed checks_mac.sh
var macChecks string

type Check struct {
	ID     string `json:"id"`
	Status string `json:"status"` // ok | bad | unknown
	Detail string `json:"detail"`
}

func scanChecks() []Check {
	var out string
	switch runtime.GOOS {
	case "windows":
		out = run("powershell", "-NoProfile", "-NonInteractive", "-Command", psChecks)
	case "darwin":
		out = run("sh", "-c", macChecks)
	}
	var list []Check
	json.Unmarshal([]byte(out), &list)
	return list
}
