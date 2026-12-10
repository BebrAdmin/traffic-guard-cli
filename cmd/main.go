package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/dotX12/traffic-guard/internal/logger"
)

var (
	removeBinary  bool
	runtimeOnly   bool
	urls          []string
	enableLogging bool
	confirmYes    bool
	removeLogs    bool
	logLevel      string
	version       = "0.1.1" // Версия будет устанавливаться при сборке через -ldflags
)

func main() {
	// Setup logger
	log := logger.New()
	logger.SetGlobalLogger(log)

	rootCmd := &cobra.Command{
		Use:           "traffic-guard",
		Short:         "Инструмент для управления блокировкой сканеров через iptables и ipset",
		Long:          "TrafficGuard CLI manages source-network blocking with iptables and ipset.\nBased on upstream TrafficGuard 0.0.5.",
		Version:       version,
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE:          runMenu,
		PersistentPreRun: func(cmd *cobra.Command, args []string) {
			// Update logger level if specified
			if logLevel != "" {
				log = logger.NewWithLevel(logLevel)
				logger.SetGlobalLogger(log)
			}
		},
	}

	rootCmd.PersistentFlags().StringVar(&logLevel, "log-level", "info", "Log level (debug, info, warn, error)")

	fullCmd := &cobra.Command{
		Use:   "full",
		Short: "Выполнить полную установку (скачать, настроить и применить)",
		Long:  `Скачивает списки подсетей, настраивает ipset и iptables, сохраняет правила для автозагрузки.`,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return apply(profile{Preset: identify(urls), URLs: urls, Logging: enableLogging, RuntimeOnly: runtimeOnly})
		},
	}
	fullCmd.Flags().StringSliceVarP(&urls, "urls", "u", []string{}, "Список URL для скачивания подсетей")
	fullCmd.Flags().BoolVarP(&enableLogging, "enable-logging", "l", false, "Включить логирование заблокированных подключений")
	fullCmd.Flags().BoolVar(&runtimeOnly, "runtime-only", false, "Apply live rules only; scheduled logging requires systemd")
	fullCmd.MarkFlagRequired("urls")

	uninstallCmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Удалить все изменения, внесённые traffic-guard",
		Long:  `Удаляет цепочки iptables/ipset, systemd сервисы и конфигурационные файлы, созданные traffic-guard.`,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return remove(cmd, confirmYes, removeLogs, removeBinary)
		},
	}
	uninstallCmd.Flags().BoolVar(&confirmYes, "yes", false, "Подтвердить удаление без интерактивного запроса")
	uninstallCmd.Flags().BoolVar(&removeLogs, "remove-logs", false, "Удалить логи traffic-guard из /var/log")

	uninstallCmd.Flags().BoolVar(&removeBinary, "remove-binary", false, "Remove the running binary from /usr/local/bin")
	rootCmd.CompletionOptions.HiddenDefaultCmd = true
	registerCommands(rootCmd, fullCmd, uninstallCmd)
	rootCmd.AddCommand(fullCmd)
	rootCmd.AddCommand(uninstallCmd)

	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
