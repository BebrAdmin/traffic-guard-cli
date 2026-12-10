package service

import (
	"fmt"
	"os"
	"strings"
)

func (s *IptablesService) SystemdState() string {
	if !s.cmdSvc.CommandExists("systemctl") {
		return "systemctl missing"
	}
	name, err := os.ReadFile("/proc/1/comm")
	if err == nil && strings.TrimSpace(string(name)) != "systemd" {
		return "systemd is not PID 1"
	}
	if _, err = s.cmdSvc.RunOutputQuiet("systemctl", "show", "--property=Version", "--value"); err != nil {
		return "systemd manager unreachable"
	}
	return "Available"
}

func ipv6Disabled() bool {
	value, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/disable_ipv6")
	return err == nil && strings.TrimSpace(string(value)) == "1"
}

func (s *IptablesService) CheckLiveRules() error {
	for _, family := range families {
		if !s.cmdSvc.CommandExists(family.tool) {
			return fmt.Errorf("%s is required; install the iptables package", family.tool)
		}
		if _, err := s.cmdSvc.RunOutputQuiet(family.tool, "-w", "5", "-S"); err != nil {
			return fmt.Errorf("%s filter table is unavailable; check kernel netfilter support and CAP_NET_ADMIN", family.tool)
		}
	}
	return nil
}

func (s *IptablesService) CheckPersistence() error {
	if reason := s.SystemdState(); reason != "Available" {
		return fmt.Errorf("automatic restoration is unavailable: %s", reason)
	}
	for _, family := range families {
		if !s.cmdSvc.CommandExists(family.tool + "-save") {
			return fmt.Errorf("%s-save is required to persist rules", family.tool)
		}
		if s.cmdSvc.CommandExists("ufw") {
			data, err := optionalFile(family.before)
			if err != nil {
				return err
			}
			if _, err = splitManaged(data, ufwManagedBlockStart, ufwManagedBlockEnd); err != nil {
				return fmt.Errorf("%s: %w", family.before, err)
			}
		}
	}
	if !s.cmdSvc.CommandExists("ufw") && s.Unit("netfilter-persistent.service")["LoadState"] != "loaded" {
		return fmt.Errorf("netfilter-persistent.service is unavailable; install iptables-persistent or use --runtime-only")
	}
	return nil
}

func (s *LoggingService) Check() error {
	cmd := NewCommandService(s.logger)
	if !cmd.CommandExists("rsyslogd") {
		return fmt.Errorf("packet log delivery requires rsyslog; install it or use --enable-logging=false")
	}
	if !cmd.CommandExists("logrotate") {
		return fmt.Errorf("bounded packet logs require logrotate; install it or use --enable-logging=false")
	}
	filters := NewIptablesService(s.logger, cmd, false)
	if filters.Unit("rsyslog.service")["LoadState"] != "loaded" {
		return fmt.Errorf("rsyslog.service is unavailable; restore it or use --enable-logging=false")
	}
	return nil
}
