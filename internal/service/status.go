package service

import (
	"fmt"
	"io"
	"os"
	"strings"
)

func (s *IptablesService) Unit(name string) map[string]string {
	data, err := s.cmdSvc.RunOutputQuiet("systemctl", "show", name,
		"--property=LoadState,ActiveState,UnitFileState,Result,LastTriggerUSec,NextElapseUSecRealtime,NextElapseUSecMonotonic")
	values := map[string]string{}
	if err != nil {
		return values
	}
	for _, line := range strings.Split(data, "\n") {
		key, val, ok := strings.Cut(line, "=")
		if ok {
			values[key] = val
		}
	}
	return values
}

type FamilyStatus struct {
	State, Entries, Parent string
	Chain, Set, Drop, Log  bool
}
type Status struct {
	IPv4, IPv6                       FamilyStatus
	Protection, Autostart, Logging   string
	Restore, Move, Timer, Aggregator map[string]string
	Warnings                         []string
}

func (s *IptablesService) inspect(f ipFamily) FamilyStatus {
	status := FamilyStatus{State: "Unknown", Entries: "Unavailable"}
	data, err := s.cmdSvc.RunOutputQuiet(f.tool, "-w", "5", "-S")
	if err != nil {
		return status
	}
	ufwHook := false
	ufwReachable := false
	for _, line := range strings.Split(data, "\n") {
		switch line {
		case "-N " + chainName:
			status.Chain = true
		case "-A INPUT -j " + chainName:
			status.Parent = "INPUT"
		case "-A " + f.ufw + " -j " + chainName:
			ufwHook = true
		case "-A INPUT -j " + f.ufw:
			ufwReachable = true
		}
		if strings.HasPrefix(line, "-A "+chainName+" ") && strings.Contains(line, "--match-set "+f.set+" src ") {
			fields := strings.Fields(line)
			for i, field := range fields[:len(fields)-1] {
				if field == "-j" {
					status.Drop = status.Drop || fields[i+1] == "DROP"
					status.Log = status.Log || fields[i+1] == "LOG"
				}
			}
		}
	}
	if status.Parent == "" && ufwHook && ufwReachable {
		status.Parent = f.ufw
	}
	sets, err := s.cmdSvc.RunOutputQuiet("ipset", "list", "-name")
	if err != nil {
		return status
	}
	for _, name := range strings.Fields(sets) {
		if name == f.set {
			status.Set = true
			break
		}
	}
	if status.Set {
		if info, err := s.cmdSvc.RunOutputQuiet("ipset", "list", f.set, "-terse"); err == nil {
			for _, line := range strings.Split(info, "\n") {
				if value, ok := strings.CutPrefix(line, "Number of entries:"); ok {
					status.Entries = strings.TrimSpace(value)
				}
			}
		}
	}
	switch {
	case status.Parent == "" && !ufwHook:
		status.State = "Inactive"
	case status.Chain && status.Set && status.Drop:
		status.State = "Active"
	default:
		status.State = "Partial"
	}
	return status
}

func (s *IptablesService) Status() Status {
	a, b := s.inspect(families[0]), s.inspect(families[1])
	result := Status{IPv4: a, IPv6: b, Protection: "Partial", Autostart: "Unknown", Logging: "Disabled"}
	if a.State == b.State {
		result.Protection = a.State
	} else if a.State == "Unknown" || b.State == "Unknown" {
		result.Protection = "Unknown"
	}
	switch {
	case a.Log && b.Log:
		result.Logging = "Enabled"
	case a.Log || b.Log:
		result.Logging = "Partial"
	case a.State == "Unknown" || b.State == "Unknown":
		result.Logging = "Unknown"
	}
	result.Restore = s.Unit(restoreUnit)
	result.Move = s.Unit(moveUnit)
	result.Timer = s.Unit(timerUnit)
	result.Aggregator = s.Unit("antiscan-aggregate.service")
	hasSaved := 0
	readable := true
	ufw := s.isUFWActive()
	for _, family := range families {
		path := family.rules
		if ufw && (family.version == IPv4 || ufwIPv6()) {
			path = family.before
		}
		saved, err := optionalFile(path)
		if err != nil {
			readable = false
		}
		local, localErr := optionalFile(directPath(family))
		if localErr != nil {
			readable = false
		}
		if strings.Contains(saved, " -j "+chainName+"\n") || strings.Contains(local, " -j "+chainName+"\n") {
			hasSaved++
		}
	}
	if readable && len(result.Restore) > 0 {
		switch {
		case hasSaved == 2 && result.Restore["UnitFileState"] == "enabled":
			result.Autostart = "Enabled"
		case hasSaved == 0 && result.Restore["UnitFileState"] != "enabled":
			result.Autostart = "Disabled"
		default:
			result.Autostart = "Partial"
		}
	}
	if result.Autostart == "Partial" {
		result.Warnings = append(result.Warnings, "saved hooks and the ipset restore unit disagree")
	}
	if result.Protection == "Partial" {
		result.Warnings = append(result.Warnings, "IPv4 and IPv6 protection differ or a referenced set/rule is missing")
	}
	if result.Logging == "Enabled" && result.Timer["ActiveState"] != "active" {
		result.Warnings = append(result.Warnings, "packet LOG rules are present, aggregation timer is not active")
	}
	return result
}

func Value(value string) string {
	if value == "" {
		return "Unavailable"
	}
	return value
}

func PrintAggregator(out io.Writer, timer, service map[string]string) {
	fmt.Fprintf(out, "Aggregator timer: %s (%s)\nAggregator service: %s, result %s\nLast trigger: %s\nNext trigger: %s\n",
		Value(timer["ActiveState"]), Value(timer["UnitFileState"]), Value(service["ActiveState"]), Value(service["Result"]),
		Value(timer["LastTriggerUSec"]), Value(nextTrigger(timer)))
}
func nextTrigger(timer map[string]string) string {
	realtime := timer["NextElapseUSecRealtime"]
	if realtime != "" && realtime != "n/a" {
		return realtime
	}
	monotonic := timer["NextElapseUSecMonotonic"]
	if monotonic != "" && monotonic != "0" && monotonic != "infinity" {
		return monotonic + " (monotonic since boot)"
	}
	return "Unavailable"
}

func (s *IptablesService) Doctor(out io.Writer, sources []string) {
	for _, tool := range []string{"iptables", "ip6tables", "iptables-restore", "ip6tables-restore", "ipset", "systemctl", "rsyslogd", "logrotate", "whois"} {
		result := "OK"
		if !s.cmdSvc.CommandExists(tool) {
			result = "Unavailable"
		}
		fmt.Fprintf(out, "%-13s %s\n", result, tool)
	}
	for _, tool := range []string{"iptables", "ip6tables", "ipset"} {
		data, err := s.cmdSvc.RunOutputQuiet(tool, "--version")
		if err != nil {
			fmt.Fprintf(out, "%-13s %s: %v\n", "Unavailable", tool, err)
		} else {
			fmt.Fprintf(out, "%-13s %s\n", "OK", data)
		}
	}
	if s.cmdSvc.CommandExists("ufw") {
		data, err := s.cmdSvc.RunOutputQuiet("env", "LC_ALL=C", "ufw", "status")
		if err != nil {
			fmt.Fprintf(out, "Unavailable   UFW: %v\n", err)
		} else {
			fmt.Fprintf(out, "OK            UFW: %s\n", strings.SplitN(data, "\n", 2)[0])
		}
	} else {
		fmt.Fprintln(out, "Unavailable   UFW")
	}
	for _, path := range []string{UFWBeforeRulesPath, UFW6BeforeRulesPath, IptablesRulesV4Path, IptablesRulesV6Path, IpsetConfigPath, RsyslogConfigPath, LogrotateConfigPath, AggregateLogsScriptPath, AggregateLogsTimerPath, IpsetRestoreServicePath} {
		data, err := os.ReadFile(path)
		switch {
		case os.IsNotExist(err):
			fmt.Fprintf(out, "Unavailable   %s\n", path)
		case err != nil:
			fmt.Fprintf(out, "Error         %s: %v\n", path, err)
		default:
			if path == UFWBeforeRulesPath || path == UFW6BeforeRulesPath {
				clean, err := splitManaged(string(data), ufwManagedBlockStart, ufwManagedBlockEnd)
				if err != nil {
					fmt.Fprintf(out, "Error         %s: %v\n", path, err)
					continue
				}
				fmt.Fprintf(out, "OK            %s (managed block: %t)\n", path, clean != string(data))
			} else {
				fmt.Fprintf(out, "OK            %s\n", path)
			}
		}
	}
	for _, name := range []string{"rsyslog.service", "logrotate.timer", "netfilter-persistent.service"} {
		unit := s.Unit(name)
		fmt.Fprintf(out, "%-13s %s (%s)\n", Value(unit["LoadState"]), name, Value(unit["ActiveState"]))
	}
	if sources != nil {
		networks, err := NewDownloader(s.logger).Download(sources)
		if err != nil {
			fmt.Fprintf(out, "Error         sources: %v\n", err)
		} else {
			fmt.Fprintf(out, "OK            sources (%d records)\n", networks.TotalCount())
		}
	}
}
