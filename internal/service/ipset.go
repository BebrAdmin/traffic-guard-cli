package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/dotX12/traffic-guard/internal/domain"

	"github.com/rs/zerolog"
)

const (
	ipsetV4Name = "SCANNERS-BLOCK-V4"
	ipsetV6Name = "SCANNERS-BLOCK-V6"
)

// IpsetService handles ipset operations
type IpsetService struct {
	logger   zerolog.Logger
	cmdSvc   *CommandService
	ipsetCmd *IpsetCommandService
}

// NewIpsetService creates a new ipset service
func NewIpsetService(logger zerolog.Logger, cmdSvc *CommandService) *IpsetService {
	return &IpsetService{
		logger:   logger,
		cmdSvc:   cmdSvc,
		ipsetCmd: NewIpsetCommandService(logger, cmdSvc),
	}
}

// Replace stages both lists before touching the live sets. ipset swap keeps existing rules bound.
func (s *IpsetService) Replace(networks *domain.NetworkList) error {
	type update struct {
		name, stage string
		family      Family
		entries     []string
	}
	var completed []update
	var created []string
	var swapped []update
	success := false
	defer func() {
		if !success {
			for i := len(swapped) - 1; i >= 0; i-- {
				u := swapped[i]
				if err := s.ipsetCmd.Swap(u.stage, u.name); err != nil {
					s.logger.Error().Err(err).Str("backup_set", u.stage).Msg("ipset rollback failed")
					return
				}
			}
			for _, name := range created {
				if err := s.ipsetCmd.Destroy(name); err != nil {
					s.logger.Warn().Err(err).Msg("remove newly created set")
				}
			}
		}
		for _, u := range completed {
			if err := s.ipsetCmd.Destroy(u.stage); err != nil {
				s.logger.Warn().Err(err).Msg("remove staging set")
			}
		}
	}()
	items := []update{
		{ipsetV4Name, fmt.Sprintf("TG4-%d", os.Getpid()), FamilyIPv4, networks.IPv4Subnets},
		{ipsetV6Name, fmt.Sprintf("TG6-%d", os.Getpid()), FamilyIPv6, networks.IPv6Subnets},
	}
	for _, u := range items {
		if len(u.entries) > 65536 {
			return errors.New("ipset capacity exceeded")
		}
		if err := s.ipsetCmd.CreateHashNet(u.stage, u.family, 1024, 65536); err != nil {
			return err
		}
		completed = append(completed, u)
		if len(u.entries) == 0 {
			continue
		}
		var input strings.Builder
		for _, entry := range u.entries {
			fmt.Fprintf(&input, "add %s %s\n", u.stage, entry)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		cmd := exec.CommandContext(ctx, "ipset", "restore")
		cmd.Stdin = strings.NewReader(input.String())
		output, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			return fmt.Errorf("populate %s: %w: %s", u.stage, err, output)
		}
	}
	names, err := s.cmdSvc.RunOutput("ipset", "list", "-name")
	if err != nil {
		return err
	}
	for _, u := range items {
		if !strings.Contains("\n"+names+"\n", "\n"+u.name+"\n") {
			if err := s.ipsetCmd.CreateHashNet(u.name, u.family, 1024, 65536); err != nil {
				return err
			}
			created = append(created, u.name)
		}
		if err := s.ipsetCmd.Swap(u.stage, u.name); err != nil {
			return err
		}
		swapped = append(swapped, u)
	}
	success = true
	return nil
}

// CreateRestoreService creates systemd service to restore ipset on boot
func (s *IpsetService) CreateRestoreService(localRules []ipFamily) error {
	s.logger.Info().Msg("Создание systemd сервиса для загрузки конфигурации ipset")

	unit := IpsetRestoreServiceTemplate
	for _, f := range localRules {
		detach := fmt.Sprintf("ExecStartPre=-/usr/sbin/%s --wait 5 -D INPUT -j %s\n", f.tool, chainName)
		restore := fmt.Sprintf("ExecStart=/usr/sbin/%s-restore --wait 5 --noflush %s\n", f.tool, directPath(f))
		unit = strings.Replace(unit, "[Install]", detach+restore+"\n[Install]", 1)
	}
	if err := WriteConfig(IpsetRestoreServicePath, unit, 0644); err != nil {
		return fmt.Errorf("failed to create systemd service: %w", err)
	}
	s.logger.Info().Str("path", IpsetRestoreServicePath).Msg("Создан systemd сервис")

	// Reload systemd daemon
	if err := s.cmdSvc.DaemonReload(); err != nil {
		s.logger.Warn().Err(err).Msg("Не удалось перезагрузить демон systemd")
	}

	// Enable service
	if err := s.cmdSvc.EnableService("antiscan-ipset-restore.service"); err != nil {
		return fmt.Errorf("failed to enable service: %w", err)
	}
	s.logger.Info().Msg("Сервис systemd успешно включен")

	s.logger.Info().Msg("Ipset будет автоматически восстановлен на системном запуске перед запуском UFW")
	return nil
}
