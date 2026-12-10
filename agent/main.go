// VulnWatch agent: inventories installed software (name+version only) and
// reports it to the VulnWatch server. No dependencies; one static binary.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	osuser "os/user"
	"path/filepath"
	"runtime"
	"time"
)

const agentVersion = "0.2.0"

type Software struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Publisher string `json:"publisher,omitempty"`
}

type Report struct {
	Token        string     `json:"token,omitempty"`
	DeployKey    string     `json:"deploy_key,omitempty"`
	User         string     `json:"user"`
	Hostname     string     `json:"hostname"`
	OS           string     `json:"os"`
	OSVersion    string     `json:"os_version"`
	AgentVersion string     `json:"agent_version"`
	Software     []Software `json:"software"`
	Checks       []Check    `json:"checks,omitempty"`
}

type Config struct {
	Server string `json:"server"`
	Token  string `json:"token,omitempty"`
	Key    string `json:"key,omitempty"`
}

func configPath() string {
	d, err := os.UserConfigDir()
	if err != nil {
		d = os.TempDir()
	}
	return filepath.Join(d, "VulnWatch", "config.json")
}

func loadConfig() (Config, error) {
	var c Config
	b, err := os.ReadFile(configPath())
	if err != nil {
		return c, err
	}
	return c, json.Unmarshal(b, &c)
}

func collect(c Config) Report {
	host, _ := os.Hostname()
	user := ""
	if u, err := osuser.Current(); err == nil {
		user = u.Username
	}
	sw, osv := scanSoftware()
	return Report{Token: c.Token, DeployKey: c.Key, User: user, Hostname: host, OS: runtime.GOOS, OSVersion: osv, AgentVersion: agentVersion, Software: sw, Checks: scanChecks()}
}

func send(server string, r Report) error {
	body, _ := json.Marshal(r)
	var err error
	for attempt, wait := 0, 2*time.Second; attempt < 4; attempt, wait = attempt+1, wait*2 {
		var resp *http.Response
		resp, err = (&http.Client{Timeout: 60 * time.Second}).Post(server+"/api/agent/report", "application/json", bytes.NewReader(body))
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return nil
			}
			if resp.StatusCode == 401 { // revoked/invalid token: retrying won't help
				return fmt.Errorf("server rejected token: %s", b)
			}
			err = fmt.Errorf("server returned %d: %s", resp.StatusCode, b)
		}
		time.Sleep(wait)
	}
	return err
}

func usage() {
	fmt.Println(`vulnwatch-agent ` + agentVersion + `
  install   --server URL (--token T | --key K)   enroll this computer and schedule a daily scan
                                         (--key = organisation deploy key for MDM/GPO rollouts)
  scan                                   scan now and report (uses saved config)
  dump                                   print the inventory as JSON, send nothing
  uninstall                              remove schedule and config`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	server := fs.String("server", "", "VulnWatch server URL")
	token := fs.String("token", "", "personal enrollment token")
	key := fs.String("key", "", "organisation deploy key (for MDM / Group Policy rollouts)")
	fs.Parse(os.Args[2:])

	switch cmd {
	case "dump":
		b, _ := json.MarshalIndent(collect(Config{Token: "-"}), "", "  ")
		fmt.Println(string(b))
	case "scan":
		c, err := loadConfig()
		if *server != "" {
			c.Server, c.Token, c.Key, err = *server, *token, *key, nil
		}
		if err != nil || c.Server == "" {
			fmt.Fprintln(os.Stderr, "not enrolled: run `install` first")
			os.Exit(1)
		}
		r := collect(c)
		if err := send(c.Server, r); err != nil {
			fmt.Fprintln(os.Stderr, "report failed:", err)
			os.Exit(1)
		}
		fmt.Printf("reported %d applications\n", len(r.Software))
	case "install":
		if *server == "" || (*token == "" && *key == "") {
			fmt.Fprintln(os.Stderr, "--server and either --token (personal) or --key (organisation deploy key) are required")
			os.Exit(1)
		}
		if err := install(Config{Server: *server, Token: *token, Key: *key}); err != nil {
			fmt.Fprintln(os.Stderr, "install failed:", err)
			os.Exit(1)
		}
	case "uninstall":
		uninstall()
	default:
		usage()
		os.Exit(1)
	}
}
