package service

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/rs/zerolog"
)

const (
	chainName = "SCANNERS-BLOCK"
)

// IptablesService handles iptables/ip6tables operations
type IptablesService struct {
	logger        zerolog.Logger
	enableLogging bool
	cmdSvc        *CommandService
	iptablesCmd   *IptablesCommandService
}

// NewIptablesService creates a new iptables service
func NewIptablesService(logger zerolog.Logger, cmdSvc *CommandService, enableLogging bool) *IptablesService {
	return &IptablesService{
		logger:        logger,
		enableLogging: enableLogging,
		cmdSvc:        cmdSvc,
		iptablesCmd:   NewIptablesCommandService(logger, cmdSvc),
	}
}

// SetupChain creates and configures iptables chains
func (s *IptablesService) SetupChain() error {
	activeUFW := s.isUFWActive()
	for _, family := range families {
		parent, other := "INPUT", family.ufw
		if activeUFW && (family.version == IPv4 || ufwIPv6()) {
			parent, other = other, parent
		}
		if err := s.setupVersionChain(family.version, family.set); err != nil {
			return err
		}
		if err := s.ensureHook(family, parent, other); err != nil {
			return err
		}
	}
	return nil
}

func (s *IptablesService) ensureHook(family ipFamily, parent, other string) error {
	output, err := s.cmdSvc.RunOutput(family.tool, "-w", "5", "-S")
	if err != nil {
		return err
	}
	counts := map[string]int{}
	for _, line := range strings.Split(output, "\n") {
		for _, name := range []string{parent, other} {
			if line == "-A "+name+" -j "+chainName {
				counts[name]++
			}
		}
	}
	if counts[parent] == 0 {
		if err := s.cmdSvc.Run(family.tool, "-w", "5", "-I", parent, "1", "-j", chainName); err != nil {
			return err
		}
	}
	for _, name := range []string{parent, other} {
		keep := 0
		if name == parent {
			keep = 1
		}
		for i := keep; i < counts[name]; i++ {
			if err := s.cmdSvc.Run(family.tool, "-w", "5", "-D", name, "-j", chainName); err != nil {
				return err
			}
		}
	}
	return nil
}

// setupVersionChain replaces only the TrafficGuard chain in an xtables transaction.
func (s *IptablesService) setupVersionChain(version IPVersion, set string) error {
	tool := s.iptablesCmd.getCommand(version)
	raw, err := s.cmdSvc.RunOutput(tool, "-w", "5", "-S")
	if err != nil {
		return err
	}
	withChain := strings.Contains("\n"+raw+"\n", "\n-N "+chainName+"\n")
	commands := []string{"*filter"}
	if withChain {
		commands = append(commands, "-F "+chainName)
	} else {
		commands = append(commands, "-N "+chainName)
	}
	appendRule := func(rule []string) { commands = append(commands, "-A "+chainName+" "+strings.Join(rule, " ")) }
	appendRule(NewRuleBuilder().MatchConntrack("ESTABLISHED", "RELATED").Jump(TargetReturn).Build())
	if s.enableLogging {
		label := "v4"
		if version == IPv6 {
			label = "v6"
		}
		appendRule(NewRuleBuilder().MatchSet(set, "src").MatchLimit("10/min", "5").Jump(TargetLog).LogPrefix(fmt.Sprintf("%q", "ANTISCAN-"+label+": ")).LogLevel("4").Build())
	}
	appendRule(NewRuleBuilder().MatchSet(set, "src").Jump(TargetDrop).Build())
	return restoreFilter(tool, append(commands, "COMMIT"))
}

func restoreFilter(tool string, lines []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, tool+"-restore", "--wait", "5", "--noflush")
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s-restore: %w: %s", tool, err, output)
	}
	return nil
}

// Save persists the upstream rules without replacing unrelated saved state.
func (s *IptablesService) Save() error {
	return s.Persistence(true)
}

func (s *IptablesService) isUFWActive() bool {
	if !s.cmdSvc.CommandExists("ufw") {
		return false
	}
	output, err := s.cmdSvc.RunOutputQuiet("env", "LC_ALL=C", "ufw", "status")
	return err == nil && strings.HasPrefix(output, "Status: active")
}

// CheckRuntime verifies that both filter tables can be inspected before updating either set.
func (s *IptablesService) CheckRuntime() error {
	if ipv6Disabled() {
		return fmt.Errorf("IPv6 is disabled by the kernel; enable IPv6 before applying the dual-stack profile")
	}
	if err := s.CheckLiveRules(); err != nil {
		return err
	}
	for _, family := range families {
		if !s.cmdSvc.CommandExists(family.tool + "-restore") {
			return fmt.Errorf("%s-restore is required to update filter rules; install the iptables package", family.tool)
		}
	}
	if !s.cmdSvc.CommandExists("ipset") {
		return fmt.Errorf("ipset is required; install the ipset package")
	}
	if _, err := s.cmdSvc.RunOutputQuiet("ipset", "list", "-name"); err != nil {
		return fmt.Errorf("ipset is unavailable; check kernel support and CAP_NET_ADMIN")
	}
	return nil
}
