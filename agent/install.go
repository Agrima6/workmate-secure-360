package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

func copySelf(dst string) error {
	src, err := os.Executable()
	if err != nil {
		return err
	}
	if a, _ := filepath.Abs(src); a == dst {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	os.MkdirAll(filepath.Dir(dst), 0o755)
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

func installedPath() string {
	d, _ := os.UserConfigDir()
	name := "vulnwatch-agent"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(d, "VulnWatch", name)
}

func install(cfg Config) error {
	exe := installedPath()
	if err := copySelf(exe); err != nil {
		return err
	}
	b, _ := json.Marshal(cfg)
	if err := os.WriteFile(configPath(), b, 0o600); err != nil {
		return err
	}
	switch runtime.GOOS {
	case "windows":
		// per-user scheduled tasks: daily + at logon; no admin rights needed for the daily one
		if out, err := exec.Command("schtasks", "/Create", "/F", "/TN", "VulnWatch", "/SC", "DAILY", "/ST", "12:00", "/TR", `"`+exe+`" scan`).CombinedOutput(); err != nil {
			return fmt.Errorf("schtasks: %v: %s", err, out)
		}
		exec.Command("schtasks", "/Create", "/F", "/TN", "VulnWatchLogon", "/SC", "ONLOGON", "/TR", `"`+exe+`" scan`).Run() // best effort
	case "darwin":
		home, _ := os.UserHomeDir()
		pl := filepath.Join(home, "Library", "LaunchAgents", "com.vulnwatch.agent.plist")
		os.MkdirAll(filepath.Dir(pl), 0o755)
		xml := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>com.vulnwatch.agent</string>
<key>ProgramArguments</key><array><string>` + exe + `</string><string>scan</string></array>
<key>RunAtLoad</key><true/><key>StartInterval</key><integer>86400</integer></dict></plist>`
		if err := os.WriteFile(pl, []byte(xml), 0o644); err != nil {
			return err
		}
		exec.Command("launchctl", "unload", pl).Run()
		exec.Command("launchctl", "load", pl).Run()
	default:
		fmt.Println("Add to cron:  0 12 * * * " + exe + " scan")
	}
	fmt.Println("Installed. Running first scan...")
	r := collect(cfg)
	if err := send(cfg.Server, r); err != nil {
		return fmt.Errorf("installed, but first report failed: %w", err)
	}
	fmt.Printf("Done - reported %d applications to %s\n", len(r.Software), cfg.Server)
	return nil
}

func uninstall() {
	switch runtime.GOOS {
	case "windows":
		exec.Command("schtasks", "/Delete", "/F", "/TN", "VulnWatch").Run()
		exec.Command("schtasks", "/Delete", "/F", "/TN", "VulnWatchLogon").Run()
	case "darwin":
		home, _ := os.UserHomeDir()
		pl := filepath.Join(home, "Library", "LaunchAgents", "com.vulnwatch.agent.plist")
		exec.Command("launchctl", "unload", pl).Run()
		os.Remove(pl)
	}
	os.Remove(configPath())
	fmt.Println("VulnWatch removed (you may delete", filepath.Dir(configPath()), "manually).")
}
