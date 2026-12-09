package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/dotX12/traffic-guard/internal/logger"
	"github.com/dotX12/traffic-guard/internal/service"
	"github.com/spf13/cobra"
)

const configPath = "/etc/traffic-guard/profile.json"
const autostartPath = "/etc/traffic-guard/autostart-disabled"
const feedBase = "https://raw.githubusercontent.com/shadow-netlab/traffic-guard-lists/refs/heads/main/public/"
const antiscanner = feedBase + "antiscanner.list"
const government = feedBase + "government_networks.list"

type profile struct {
	Preset      string   `json:"preset"`
	URLs        []string `json:"urls"`
	Logging     bool     `json:"logging"`
	RuntimeOnly bool     `json:"runtime_only,omitempty"`
}

func identify(urls []string) string {
	switch {
	case len(urls) == 1 && urls[0] == antiscanner:
		return "antiscanner"
	case len(urls) == 1 && urls[0] == government:
		return "government"
	case len(urls) == 2 && (urls[0] == antiscanner && urls[1] == government || urls[0] == government && urls[1] == antiscanner):
		return "comprehensive"
	}
	return "custom"
}
func loadProfile() (profile, error) {
	var p profile
	data, err := os.ReadFile(configPath)
	if os.IsNotExist(err) {
		return p, errors.New("no saved configuration; run traffic-guard start PRESET or traffic-guard full -u URL")
	}
	if err != nil {
		return p, err
	}
	if err = json.Unmarshal(data, &p); err != nil {
		return p, fmt.Errorf("read saved configuration: %w", err)
	}
	if len(p.URLs) == 0 {
		return p, errors.New("saved configuration has no sources")
	}
	return p, nil
}
func selectProfile(name string, sources []string, logging bool) (profile, error) {
	if name != "custom" && len(sources) != 0 {
		return profile{}, errors.New("--urls is only used with the custom preset")
	}
	switch name {
	case "antiscanner":
		sources = []string{antiscanner}
	case "government":
		sources = []string{government}
	case "comprehensive":
		sources = []string{antiscanner, government}
	case "custom":
		if len(sources) == 0 {
			return profile{}, errors.New("custom requires -u URL (repeatable)")
		}
	default:
		return profile{}, fmt.Errorf("unknown preset %q; run traffic-guard presets", name)
	}
	return profile{Preset: name, URLs: sources, Logging: logging}, nil
}

func firewall(logging bool) *service.IptablesService {
	log := logger.Global().Logger
	return service.NewIptablesService(log, service.NewCommandService(log), logging)
}

func apply(p profile) error {
	return withMutation(func() error {
		log := logger.Global().Logger
		cmd := service.NewCommandService(log)
		installer := service.NewInstallerService(log)
		// Retrieve and validate all sources before touching a working installation.
		networks, err := service.NewDownloader(log).Download(p.URLs)
		if err != nil {
			return err
		}
		if endpoint := strings.Fields(os.Getenv("SSH_CONNECTION")); len(endpoint) > 0 {
			client, err := netip.ParseAddr(endpoint[0])
			if err == nil {
				client = client.Unmap()
				for _, entries := range [][]string{networks.IPv4Subnets, networks.IPv6Subnets} {
					for _, entry := range entries {
						prefix, err := netip.ParsePrefix(entry)
						if err == nil && prefix.Contains(client) {
							return fmt.Errorf("source prefix %s matches the current SSH client", prefix)
						}
					}
				}
			}
		}
		persist := !p.RuntimeOnly
		if _, err = os.Stat(autostartPath); err == nil {
			persist = false
		} else if !os.IsNotExist(err) {
			return err
		}
		filters := firewall(p.Logging)
		if (persist || p.Logging) && filters.SystemdState() != "Available" {
			return errors.New("systemd is unavailable; automatic restoration and scheduled log aggregation are unavailable. Use --runtime-only --enable-logging=false for live protection")
		}
		if p.Logging {
			if err = service.NewLoggingService(log).Check(); err != nil {
				return err
			}
		}
		if !p.RuntimeOnly {
			if err = installer.EnsureDependencies(); err != nil {
				return err
			}
		}
		if err = filters.CheckRuntime(); err != nil {
			return err
		}
		if persist {
			if err = installer.EnsureNetfilterPersistent(); err != nil {
				return err
			}
			if err = filters.CheckPersistence(); err != nil {
				return err
			}
		}
		if p.Logging {
			if err = service.NewLoggingService(log).Setup(); err != nil {
				return err
			}
		}
		if err = service.NewIpsetService(log, cmd).Replace(networks); err != nil {
			return err
		}
		if err = filters.SetupChain(); err != nil {
			return err
		}
		if !p.Logging {
			if err = service.NewUninstallerService(log, cmd).StopAggregation(); err != nil {
				return err
			}
		}
		if persist {
			if err = filters.Save(); err != nil {
				return err
			}
		}
		data, err := json.MarshalIndent(p, "", "  ")
		if err != nil {
			return err
		}
		return service.WriteConfig(configPath, string(data)+"\n", 0600)
	})
}

func setBoot(enabled bool) error {
	return withMutation(func() error { return changeBoot(enabled) })
}
func changeBoot(enabled bool) error {
	f := firewall(false)
	if f.SystemdState() != "Available" {
		return errors.New("systemd is unavailable; boot restoration cannot be managed")
	}
	if enabled {
		if err := f.CheckRuntime(); err != nil {
			return err
		}
		if err := service.NewInstallerService(logger.Global().Logger).EnsureNetfilterPersistent(); err != nil {
			return err
		}
		if err := f.CheckPersistence(); err != nil {
			return err
		}
	}
	if err := f.Persistence(enabled); err != nil {
		return err
	}
	if enabled {
		return deleteIfPresent(autostartPath)
	}
	return service.WriteConfig(autostartPath, "disabled\n", 0600)
}
func stopPersistently() error {
	return withMutation(func() error {
		f := firewall(false)
		if err := f.CheckLiveRules(); err != nil {
			return err
		}
		if err := changeBoot(false); err != nil {
			return err
		}
		return f.Stop()
	})
}
func deleteIfPresent(path string) error {
	err := os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}
func confirm(cmd *cobra.Command, label string) bool {
	fmt.Fprint(cmd.OutOrStdout(), label+" [y/N] ")
	value, err := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
	value = strings.ToLower(strings.TrimSpace(value))
	return (err == nil || value != "") && (value == "y" || value == "yes")
}
func remove(cmd *cobra.Command, yes, logs, binary bool) error {
	if !yes && !confirm(cmd, "Remove TrafficGuard configuration?") {
		return nil
	}
	return cleanup(logs, binary)
}
func cleanup(logs, binary bool) error {
	return withMutation(func() error {
		installed := "/usr/local/bin/traffic-guard"
		if binary {
			current, err := os.Executable()
			if err != nil {
				return err
			}
			current, err = filepath.EvalSymlinks(current)
			if err != nil {
				return err
			}
			info, err := os.Lstat(installed)
			if err != nil {
				return err
			}
			if current != installed || !info.Mode().IsRegular() {
				return fmt.Errorf("--remove-binary requires running the regular file at %s", installed)
			}
		}
		log := logger.Global().Logger
		if err := service.NewUninstallerService(log, service.NewCommandService(log)).Uninstall(logs); err != nil {
			return err
		}
		if err := errors.Join(deleteIfPresent(configPath), deleteIfPresent(autostartPath)); err != nil {
			return err
		}
		// Rmdir only if empty; an administrator may keep other files here.
		entries, err := os.ReadDir(filepath.Dir(configPath))
		if err == nil && len(entries) == 0 {
			if err = os.Remove(filepath.Dir(configPath)); err != nil {
				return err
			}
		}
		if binary {
			if err := os.Remove(installed); err != nil {
				return err
			}
			const completion = "/usr/share/bash-completion/completions/traffic-guard"
			data, err := os.ReadFile(completion)
			if os.IsNotExist(err) {
				return nil
			}
			if err != nil {
				return err
			}
			if strings.HasPrefix(string(data), "# Installed by TrafficGuard CLI\n") {
				return deleteIfPresent(completion)
			}
			return nil
		}
		return nil
	})
}
