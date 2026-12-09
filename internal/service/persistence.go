package service

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const restoreUnit = "antiscan-ipset-restore.service"
const moveUnit = "antiscan-move-rules.service"
const timerUnit = "antiscan-aggregate.timer"

type ipFamily struct {
	version                       IPVersion
	tool, set, ufw, before, rules string
}

var families = []ipFamily{
	{IPv4, "iptables", ipsetV4Name, "ufw-before-input", UFWBeforeRulesPath, IptablesRulesV4Path},
	{IPv6, "ip6tables", ipsetV6Name, "ufw6-before-input", UFW6BeforeRulesPath, IptablesRulesV6Path},
}

func optionalFile(path string) (string, error) {
	content, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return string(content), err
}

// Replace an existing file without truncating it, preserving its access mode.
func WriteConfig(path, content string, mode os.FileMode) error {
	info, err := os.Lstat(path)
	if err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", path)
		}
		mode = info.Mode().Perm()
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".traffic-guard-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(mode); err == nil {
		_, err = f.WriteString(content)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func splitManaged(content, start, end string) (string, error) {
	var kept []string
	inside := false
	for _, line := range strings.Split(content, "\n") {
		switch strings.TrimSpace(line) {
		case start:
			if inside {
				return "", errors.New("nested TrafficGuard markers")
			}
			inside = true
		case end:
			if !inside {
				return "", errors.New("unmatched TrafficGuard end marker")
			}
			inside = false
		default:
			if !inside {
				kept = append(kept, line)
			}
		}
	}
	if inside {
		return "", errors.New("unclosed TrafficGuard block")
	}
	return strings.Join(kept, "\n"), nil
}

func setRecord(line string) bool {
	f := strings.Fields(line)
	return len(f) > 1 && (f[0] == "create" || f[0] == "add") && (f[1] == ipsetV4Name || f[1] == ipsetV6Name)
}
func ownRule(line string) bool {
	f := strings.Fields(line)
	return len(f) > 1 && ((f[0] == ":"+chainName) || (f[0] == "-A" && f[1] == chainName) ||
		(len(f) == 4 && f[0] == "-A" && (f[1] == "INPUT" || f[1] == "ufw-before-input" || f[1] == "ufw6-before-input") && f[2] == "-j" && f[3] == chainName))
}
func removeLines(content string, predicate func(string) bool) string {
	var kept []string
	for _, line := range strings.Split(content, "\n") {
		if !predicate(line) {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n")
}

// The chain declaration and hook belong ahead of existing filter rules.
func insertFilter(content, header, rules string) (string, error) {
	lines := strings.SplitAfter(content, "\n")
	inFilter := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "*filter" {
			inFilter = true
			continue
		}
		if inFilter && (strings.HasPrefix(trimmed, "-") || trimmed == "COMMIT") {
			lines = append(lines[:i], append([]string{header, rules}, lines[i:]...)...)
			return strings.Join(lines, ""), nil
		}
	}
	return "", errors.New("missing filter section")
}
func ufwIPv6() bool {
	cfg, _ := optionalFile("/etc/default/ufw")
	for _, line := range strings.Split(cfg, "\n") {
		if strings.EqualFold(strings.Trim(strings.TrimSpace(line), "\"'"), "IPV6=no") || strings.TrimSpace(line) == "IPV6=\"no\"" {
			return false
		}
	}
	return true
}

func directPath(f ipFamily) string {
	if f.version == IPv4 {
		return "/etc/traffic-guard/boot.v4"
	}
	return "/etc/traffic-guard/boot.v6"
}

func (s *IptablesService) Persistence(enabled bool) error {
	installedUFW := s.cmdSvc.CommandExists("ufw")
	var localRules []ipFamily
	ufw := enabled && s.isUFWActive()
	type change struct{ path, old, new string }
	var changes []change
	add := func(path string, transform func(string) (string, error)) error {
		old, err := optionalFile(path)
		if err != nil {
			return err
		}
		next, err := transform(old)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if old != next {
			changes = append(changes, change{path, old, next})
		}
		return nil
	}
	for _, family := range families {
		useUFW := ufw && (family.version == IPv4 || ufwIPv6())
		useLocal := enabled && installedUFW && !useUFW
		if useLocal {
			localRules = append(localRules, family)
		}
		var chainRules string
		if enabled {
			raw, err := s.cmdSvc.RunOutput(family.tool+"-save", "-t", "filter")
			if err != nil {
				return err
			}
			for _, line := range strings.Split(raw, "\n") {
				if strings.HasPrefix(line, "-A "+chainName+" ") {
					chainRules += line + "\n"
				}
			}
			if chainRules == "" {
				return fmt.Errorf("%s: apply protection before enabling autostart", family.tool)
			}
		}
		err := add(family.before, func(old string) (string, error) {
			clean, err := splitManaged(old, ufwManagedBlockStart, ufwManagedBlockEnd)
			if err != nil || !useUFW {
				return clean, err
			}
			// Enclose the rule group in the upstream markers so disable/uninstall can excise it.
			block := ufwManagedBlockStart + "\n:" + chainName + " - [0:0]\n-A " + family.ufw + " -j " + chainName + "\n" + chainRules + ufwManagedBlockEnd + "\n"
			return insertFilter(clean, block, "")
		})
		if err != nil {
			return err
		}
		err = add(family.rules, func(old string) (string, error) {
			clean := removeLines(old, ownRule)
			if !enabled || useUFW || useLocal {
				return clean, nil
			}
			if !strings.Contains("\n"+clean, "\n*filter\n") {
				if clean != "" && !strings.HasSuffix(clean, "\n") {
					clean += "\n"
				}
				clean += "*filter\nCOMMIT\n"
			}
			return insertFilter(clean, ":"+chainName+" - [0:0]\n", "-A INPUT -j "+chainName+"\n"+chainRules)
		})
		if err != nil {
			return err
		}
		err = add(directPath(family), func(old string) (string, error) {
			if !useLocal {
				return "", nil
			}
			return "*filter\n:" + chainName + " - [0:0]\n-F " + chainName + "\n-I INPUT 1 -j " + chainName + "\n" + chainRules + "COMMIT\n", nil
		})
		if err != nil {
			return err
		}
	}
	if err := add(IpsetConfigPath, func(old string) (string, error) {
		clean := removeLines(old, setRecord)
		if !enabled {
			return clean, nil
		}
		for _, family := range families {
			raw, err := s.cmdSvc.RunOutput("ipset", "save", family.set)
			if err != nil {
				return "", err
			}
			if clean != "" && !strings.HasSuffix(clean, "\n") {
				clean += "\n"
			}
			clean += strings.TrimRight(raw, "\n") + "\n"
		}
		return clean, nil
	}); err != nil {
		return err
	}
	if err := add(IpsetConfigPathAlt, func(old string) (string, error) { return removeLines(old, setRecord), nil }); err != nil {
		return err
	}

	// No reload: current filtering is owned by SetupChain/Stop, independently of saved rules.
	if enabled {
		if !installedUFW {
			if err := s.cmdSvc.EnableService("netfilter-persistent.service"); err != nil {
				return err
			}
		}
		if err := NewIpsetService(s.logger, s.cmdSvc).CreateRestoreService(localRules); err != nil {
			return err
		}
	}
	for i, c := range changes {
		err := error(nil)
		if c.new == "" && (c.path == directPath(families[0]) || c.path == directPath(families[1])) {
			err = os.Remove(c.path)
		} else {
			err = WriteConfig(c.path, c.new, 0640)
		}
		if err != nil {
			for j := i - 1; j >= 0; j-- {
				p := changes[j]
				err = errors.Join(err, WriteConfig(p.path, p.old, 0640))
			}
			return err
		}
	}
	if s.cmdSvc.CommandExists("systemctl") {
		for _, unit := range []string{moveUnit, restoreUnit} {
			if enabled && unit == restoreUnit {
				continue
			}
			state := s.Unit(unit)
			if state["UnitFileState"] == "enabled" || state["UnitFileState"] == "enabled-runtime" {
				if err := s.cmdSvc.DisableService(unit); err != nil {
					return err
				}
			}
			if state["ActiveState"] == "active" {
				if err := s.cmdSvc.StopService(unit); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// Stop unlinks the upstream hooks and keeps rules and sets available for enable/restart.
func (s *IptablesService) Stop() error {
	for _, family := range families {
		raw, err := s.cmdSvc.RunOutput(family.tool, "-w", "5", "-S")
		if err != nil {
			return err
		}
		for _, line := range strings.Split(raw, "\n") {
			for _, parent := range []string{"INPUT", family.ufw} {
				if line == "-A "+parent+" -j "+chainName {
					if err := s.cmdSvc.Run(family.tool, "-w", "5", "-D", parent, "-j", chainName); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}
