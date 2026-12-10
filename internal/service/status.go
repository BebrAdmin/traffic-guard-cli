package service

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

func (s *IptablesService) Unit(name string) map[string]string {
	data, err := s.cmdSvc.RunOutputQuiet("systemctl", "show", name,
		"--property=LoadState,ActiveState,UnitFileState,Result,LastTriggerUSec,ExecMainExitTimestamp,NextElapseUSecRealtime")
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
	State, Entries, Parent, Detail string
	Chain, Set, Drop, Log          bool
}
type Status struct {
	IPv4, IPv6                               FamilyStatus
	Protection, Autostart, Logging, Delivery string
	Restore, Move, Timer, Aggregator         map[string]string
	Warnings                                 []string
}

func (s *IptablesService) inspect(f ipFamily, sets string, setsErr error) FamilyStatus {
	status := FamilyStatus{State: "Unknown", Entries: "Unavailable"}
	if f.version == IPv6 && ipv6Disabled() {
		status.State = "Unavailable"
		status.Detail = "IPv6 disabled in the kernel"
		return status
	}
	if !s.cmdSvc.CommandExists(f.tool) {
		status.State = "Unavailable"
		status.Detail = f.tool + " is missing"
		return status
	}
	data, err := s.cmdSvc.RunOutputQuiet(f.tool, "-w", "5", "-S")
	if err != nil {
		status.State = "Unavailable"
		status.Detail = f.tool + " filter table is unavailable"
		if os.Geteuid() != 0 || strings.Contains(strings.ToLower(data), "permission denied") {
			status.State = "Unknown"
			status.Detail = "insufficient netfilter permissions"
		}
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
	if setsErr != nil {
		if status.Parent != "" {
			status.State = "Partial"
		}
		status.Detail = "ipset could not be inspected"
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
	case status.Parent != "" && status.Chain && status.Set && status.Drop:
		status.State = "Active"
	default:
		status.State = "Partial"
	}
	return status
}

func (s *IptablesService) Status() Status {
	sets, err := s.cmdSvc.RunOutputQuiet("ipset", "list", "-name")
	a, b := s.inspect(families[0], sets, err), s.inspect(families[1], sets, err)
	result := Status{IPv4: a, IPv6: b, Protection: "Partial", Autostart: "Unknown", Logging: "Disabled", Delivery: "Disabled"}
	if a.State == b.State {
		result.Protection = a.State
	} else if a.State != "Active" && b.State != "Active" && a.State != "Partial" && b.State != "Partial" {
		result.Protection = "Unknown"
	}
	switch {
	case a.Log && b.Log:
		result.Logging = "Enabled"
	case a.Log || b.Log:
		result.Logging = "Partial"
	case a.State == "Unknown" || b.State == "Unknown" || a.State == "Unavailable" || b.State == "Unavailable":
		result.Logging = "Unknown"
	}
	result.Restore = s.Unit(restoreUnit)

	result.Timer = s.Unit(timerUnit)
	result.Aggregator = s.Unit("antiscan-aggregate.service")
	if result.Logging != "Disabled" {
		result.Delivery = "Unknown"
		rsyslog := s.Unit("rsyslog.service")
		if len(rsyslog) == 0 || rsyslog["LoadState"] != "loaded" {
			result.Delivery = "Unavailable"
		} else if rsyslog["ActiveState"] == "failed" {
			result.Delivery = "Failed"
		} else if rsyslog["ActiveState"] != "active" {
			result.Delivery = "Inactive"
		} else if data, err := optionalFile(RsyslogConfigPath); err == nil {
			if strings.Contains(data, IPv4LogPath) && strings.Contains(data, IPv6LogPath) {
				result.Delivery = "Active"
			} else {
				result.Delivery = "Partial"
			}
		}
	}
	result.Autostart = s.bootState(result.Restore)
	if result.IPv6.Detail != "" || result.IPv4.Detail != "" {
		for _, state := range []FamilyStatus{result.IPv4, result.IPv6} {
			if state.Detail != "" {
				result.Warnings = append(result.Warnings, state.Detail)
			}
		}
	}
	if result.Autostart == "Partial" {
		result.Warnings = append(result.Warnings, "saved hooks and the ipset restore unit disagree")
	}
	if result.Protection == "Partial" {
		result.Warnings = append(result.Warnings, "IPv4 and IPv6 protection differ or a referenced set/rule is missing")
	}
	if result.Logging == "Enabled" && AggregatorState(result.Timer, result.Aggregator) != "Healthy" && AggregatorState(result.Timer, result.Aggregator) != "Pending" {
		result.Warnings = append(result.Warnings, "packet LOG rules are present; check the aggregation timer and last run")
	}
	return result
}

func (s *IptablesService) bootState(restore map[string]string) string {
	if len(restore) == 0 {
		if os.Geteuid() != 0 {
			return "Unknown"
		}
		return "Unavailable"
	}
	stored, err := optionalFile(IpsetConfigPath)
	if err != nil {
		return "Unknown"
	}
	hasSaved := 0
	ufw := s.isUFWActive()
	persistentAvailable := true
	for _, family := range families {
		path := family.rules
		if ufw && (family.version == IPv4 || ufwIPv6()) {
			path = family.before
		}
		saved, err := optionalFile(path)
		local, localErr := optionalFile(directPath(family))
		if err != nil || localErr != nil {
			return "Unknown"
		}
		savedHook := strings.Contains(saved, " -j "+chainName+"\n")
		localHook := strings.Contains(local, " -j "+chainName+"\n")
		if savedHook || localHook {
			if strings.Contains(stored, "create "+family.set+" ") {
				hasSaved++
			}
			if !localHook && path == family.rules && s.Unit("netfilter-persistent.service")["UnitFileState"] != "enabled" {
				persistentAvailable = false
			}
		}
	}
	bootEnabled := restore["UnitFileState"] == "enabled"
	switch {
	case hasSaved == 2 && bootEnabled && persistentAvailable:
		return "Enabled"
	case hasSaved == 0 && !bootEnabled:
		return "Disabled"
	default:
		return "Partial"
	}
}

func Value(value string) string {
	if value == "" || value == "n/a" || value == "0" {
		return "Unavailable"
	}
	return value
}
func AggregatorState(timer, unit map[string]string) string {
	if timer["LoadState"] != "loaded" || unit["LoadState"] != "loaded" {
		return "Unavailable"
	}
	if timer["ActiveState"] == "failed" || unit["ActiveState"] == "failed" || (unit["Result"] != "" && unit["Result"] != "success") {
		return "Failed"
	}
	if timer["ActiveState"] != "active" {
		return "Inactive"
	}
	if Value(unit["ExecMainExitTimestamp"]) == "Unavailable" {
		return "Pending"
	}
	return "Healthy"
}

func (s *IptablesService) PrintAggregator(out io.Writer, timer, unit map[string]string) {
	fmt.Fprintf(out, "Aggregator: %s\nTimer: %s (%s)\nLast result: %s\nLast completed: %s\nNext run: %s\n",
		AggregatorState(timer, unit), Value(timer["ActiveState"]), Value(timer["UnitFileState"]),
		Value(unit["Result"]), Value(unit["ExecMainExitTimestamp"]), s.nextTrigger(timer))
}

func (s *IptablesService) nextTrigger(timer map[string]string) string {
	if timer["ActiveState"] != "active" {
		return "Unavailable"
	}
	if value := Value(timer["NextElapseUSecRealtime"]); value != "Unavailable" {
		return value
	}
	// Read the native microsecond value. The human-readable systemctl monotonic
	// timestamp is time since boot, not a duration from this instant.
	data, err := s.cmdSvc.RunOutputQuiet("busctl", "get-property", "org.freedesktop.systemd1",
		"/org/freedesktop/systemd1/unit/antiscan_2daggregate_2etimer", "org.freedesktop.systemd1.Timer", "NextElapseUSecMonotonic")
	fields := strings.Fields(data)
	if err != nil || len(fields) != 2 || fields[0] != "t" {
		return "Unavailable"
	}
	raw, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return "Unavailable"
	}
	return monotonicRemaining(raw)
}

func (s *IptablesService) Doctor(out io.Writer, sources []string) {
	fmt.Fprintln(out, "\nRequired for filtering")
	for _, tool := range []string{"iptables", "ip6tables", "iptables-restore", "ip6tables-restore", "ipset"} {
		result := "OK"
		if !s.cmdSvc.CommandExists(tool) {
			result = "Unavailable"
		}
		fmt.Fprintf(out, "%-13s %s\n", result, tool)
	}
	fmt.Fprintln(out, "\nConditional components")
	state := s.SystemdState()
	fmt.Fprintf(out, "%-13s %s\n", state, "boot restoration and scheduled aggregation")
	for _, tool := range []struct{ name, purpose string }{
		{"ufw", "optional firewall backend"}, {"netfilter-persistent", "boot restore without UFW"},
		{"rsyslogd", "packet log delivery"}, {"logrotate", "required with packet logging"}, {"whois", "optional ASN enrichment"},
	} {
		outcome := "Unavailable"
		if s.cmdSvc.CommandExists(tool.name) {
			outcome = "OK"
		}
		fmt.Fprintf(out, "%-13s %s (%s)\n", outcome, tool.name, tool.purpose)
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
