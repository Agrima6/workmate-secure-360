package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

func run(name string, args ...string) string {
	out, err := exec.Command(name, args...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func scanSoftware() ([]Software, string) {
	switch runtime.GOOS {
	case "windows":
		return scanWindows()
	case "darwin":
		return scanDarwin()
	default:
		return scanLinux()
	}
}

// ---------- Windows: registry Uninstall keys (64-bit, 32-bit, per-user) via PowerShell ----------
const psInventory = `$p='HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
@(Get-ItemProperty $p -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -and -not $_.SystemComponent } | Select-Object @{n='name';e={$_.DisplayName}},@{n='version';e={$_.DisplayVersion}},@{n='publisher';e={$_.Publisher}}) | ConvertTo-Json -Compress`

func scanWindows() ([]Software, string) {
	var list []Software
	json.Unmarshal([]byte(run("powershell", "-NoProfile", "-NonInteractive", "-Command", psInventory)), &list)
	ver := run("powershell", "-NoProfile", "-NonInteractive", "-Command",
		"$o=Get-CimInstance Win32_OperatingSystem; \"$($o.Caption) $($o.Version)\"")
	return dedupe(list), ver
}

// ---------- macOS: read CFBundleShortVersionString from every .app ----------
func scanDarwin() ([]Software, string) {
	home, _ := os.UserHomeDir()
	var list []Software
	for _, dir := range []string{"/Applications", "/Applications/Utilities", filepath.Join(home, "Applications")} {
		apps, _ := filepath.Glob(filepath.Join(dir, "*.app"))
		for _, app := range apps {
			plist := filepath.Join(app, "Contents", "Info.plist")
			raw := run("plutil", "-convert", "json", "-o", "-", plist)
			if raw == "" {
				continue
			}
			var m map[string]any
			if json.Unmarshal([]byte(raw), &m) != nil {
				continue
			}
			v, _ := m["CFBundleShortVersionString"].(string)
			if v == "" {
				v, _ = m["CFBundleVersion"].(string)
			}
			list = append(list, Software{Name: strings.TrimSuffix(filepath.Base(app), ".app"), Version: v})
		}
	}
	return dedupe(list), "macOS " + run("sw_vers", "-productVersion")
}

// ---------- Linux: dpkg or rpm ----------
func scanLinux() ([]Software, string) {
	var list []Software
	out := run("dpkg-query", "-W", "-f", "${Package}\t${Version}\n")
	if out == "" {
		out = run("rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n")
	}
	for _, l := range strings.Split(out, "\n") {
		if p := strings.SplitN(l, "\t", 2); len(p) == 2 {
			list = append(list, Software{Name: p[0], Version: p[1]})
		}
	}
	return dedupe(list), "Linux " + run("uname", "-r")
}

func dedupe(in []Software) []Software {
	seen := map[string]bool{}
	var out []Software
	for _, s := range in {
		s.Name = strings.TrimSpace(s.Name)
		k := s.Name + "\x00" + s.Version
		if s.Name == "" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}
