package service

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rs/zerolog"
)

const (
	ufwManagedBlockStart = "# SCANNERS-BLOCK chain - managed by antiscan"
	ufwManagedBlockEnd   = "# END SCANNERS-BLOCK"
)

// UninstallerService reverts TrafficGuard-managed system changes.
type UninstallerService struct {
	logger      zerolog.Logger
	cmdSvc      *CommandService
	iptablesCmd *IptablesCommandService
	ipsetCmd    *IpsetCommandService
}

// NewUninstallerService creates a new uninstaller service.
func NewUninstallerService(logger zerolog.Logger, cmdSvc *CommandService) *UninstallerService {
	return &UninstallerService{
		logger:      logger,
		cmdSvc:      cmdSvc,
		iptablesCmd: NewIptablesCommandService(logger, cmdSvc),
		ipsetCmd:    NewIpsetCommandService(logger, cmdSvc),
	}
}

// Uninstall removes TrafficGuard artifacts and restores firewall state.
func (s *UninstallerService) Uninstall(removeLogs bool) error {
	s.logger.Info().Msg("=== Uninstall TrafficGuard ===")
	s.logger.Info().Msg("TrafficGuard does not modify Linux routing tables (ip rule/ip route), skipping routing rollback")

	firewall := NewIptablesService(s.logger, s.cmdSvc, false)
	if err := firewall.CheckLiveRules(); err != nil {
		return err
	}
	if !s.cmdSvc.CommandExists("ipset") {
		return errors.New("ipset is required to remove managed sets")
	}
	if err := firewall.Persistence(false); err != nil {
		return err
	}
	if err := firewall.Stop(); err != nil {
		return err
	}
	for _, family := range families {
		raw, err := s.cmdSvc.RunOutput(family.tool, "-w", "5", "-S")
		if err != nil {
			return err
		}
		if strings.Contains("\n"+raw+"\n", "\n-N "+chainName+"\n") {
			if err := restoreFilter(family.tool, []string{"*filter", "-F " + chainName, "-X " + chainName, "COMMIT"}); err != nil {
				return err
			}
		}
	}
	sets, err := s.cmdSvc.RunOutput("ipset", "list", "-name")
	if err != nil {
		return err
	}
	for _, name := range strings.Fields(sets) {
		if name == ipsetV4Name || name == ipsetV6Name {
			if err := s.ipsetCmd.Destroy(name); err != nil {
				return err
			}
		}
	}
	if err := s.StopAggregation(); err != nil {
		return err
	}
	if _, err := os.Stat("/run/traffic-guard-aggregate"); err == nil &&
		firewall.Unit("antiscan-aggregate.service")["LoadState"] == "loaded" {
		if err := s.cmdSvc.Run("systemctl", "clean", "--what=runtime", "antiscan-aggregate.service"); err != nil {
			return err
		}
	}
	_, logConfigErr := os.Stat(RsyslogConfigPath)
	if err := s.removeArtifacts(removeLogs); err != nil {
		return err
	}
	err = s.reloadSystemdDaemon()
	if logConfigErr == nil && s.cmdSvc.IsServiceActive("rsyslog.service") {
		err = errors.Join(err, restartRsyslog(s.cmdSvc))
	}
	return err
}

func (s *UninstallerService) StopAggregation() error {
	fire := NewIptablesService(s.logger, s.cmdSvc, false)
	timer := fire.Unit(timerUnit)
	if timer["LoadState"] != "loaded" {
		return nil
	}
	if err := s.cmdSvc.Run("systemctl", "disable", "--now", timerUnit); err != nil {
		return err
	}
	return s.cmdSvc.StopService("antiscan-aggregate.service")
}

func (s *UninstallerService) removeArtifacts(removeLogs bool) error {
	var cleanup error
	paths := []string{
		IpsetRestoreServicePath,
		MoveRulesServicePath,
		AggregateLogsServicePath,
		AggregateLogsTimerPath,
		AggregateLogsScriptPath,
		RsyslogConfigPath,
		LogrotateConfigPath,
	}

	for _, path := range paths {
		if err := removeFileIfExists(path); err != nil {
			cleanup = errors.Join(cleanup, fmt.Errorf("%s: %w", path, err))
		}
	}

	if !removeLogs {
		return cleanup
	}
	for _, base := range []string{IPv4LogPath, IPv6LogPath, AggregateLogPath} {
		cleanup = errors.Join(cleanup, removeFileIfExists(base))
		logFiles, err := filepath.Glob(base + ".*")
		cleanup = errors.Join(cleanup, err)
		for _, logFile := range logFiles {
			suffix := strings.TrimPrefix(logFile, base+".")
			suffix = strings.TrimSuffix(suffix, ".gz")
			if strings.Trim(suffix, "0123456789") == "" && suffix != "" {
				cleanup = errors.Join(cleanup, removeFileIfExists(logFile))
			}
		}
	}
	return cleanup
}

func (s *UninstallerService) reloadSystemdDaemon() error {
	if NewIptablesService(s.logger, s.cmdSvc, false).SystemdState() != "Available" {
		return nil
	}

	return s.cmdSvc.DaemonReload()
}

func removeFileIfExists(path string) error {
	err := os.Remove(path)
	if err == nil || os.IsNotExist(err) {
		return nil
	}
	return err
}
