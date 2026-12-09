package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"

	"github.com/dotX12/traffic-guard/internal/service"
	"github.com/spf13/cobra"
)

func logCommand(aggregator bool) *cobra.Command {
	use, short := "logs [aggregate|ipv4|ipv6|service]", "Show logs or follow the selected stream"
	maxArgs := 1
	if aggregator {
		use, short, maxArgs = "logs", "Show the aggregator journal", 0
	}
	var count int
	var follow bool
	cmd := &cobra.Command{Use: use, Short: short, Args: cobra.MaximumNArgs(maxArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			kind := "aggregate"
			if aggregator {
				kind = "service"
			} else if len(args) == 1 {
				kind = args[0]
			}
			stream := follow || (!aggregator && len(args) == 0 && !cmd.Flags().Changed("lines") && !cmd.Flags().Changed("follow"))
			return showLogs(cmd, kind, count, stream)
		}}
	if !aggregator {
		cmd.GroupID = "monitoring"
		cmd.ValidArgs = []string{"aggregate", "ipv4", "ipv6", "service"}
	}
	cmd.Flags().IntVarP(&count, "lines", "n", 50, "Number of recent lines")
	cmd.Flags().BoolVarP(&follow, "follow", "f", false, "Continue streaming until interrupted")
	return cmd
}

func showLogs(cmd *cobra.Command, kind string, count int, follow bool) error {
	if count < 0 {
		return fmt.Errorf("--lines must be non-negative")
	}
	executable := "tail"
	args := []string{"-n", strconv.Itoa(count)}
	if kind == "service" {
		if firewall(false).Unit("antiscan-aggregate.service")["LoadState"] != "loaded" {
			return errors.New("aggregator is unavailable")
		}
		executable = "journalctl"
		args = append(args, "--no-pager", "-u", "antiscan-aggregate.service")
		if follow {
			args = append(args, "-f")
		}
	} else {
		paths := map[string]string{"aggregate": service.AggregateLogPath, "ipv4": service.IPv4LogPath, "ipv6": service.IPv6LogPath}
		path, ok := paths[kind]
		if !ok {
			return fmt.Errorf("unknown log stream %q", kind)
		}
		file, err := os.Open(path)
		switch {
		case errors.Is(err, os.ErrPermission):
			return errors.New("permission denied; use sudo or an account with log access")
		case errors.Is(err, os.ErrNotExist):
			snapshot := firewall(false).Status()
			if snapshot.Logging == "Disabled" {
				return errors.New("logging is disabled")
			}
			if kind == "aggregate" && service.AggregatorState(snapshot.Timer, snapshot.Aggregator) == "Unavailable" {
				return errors.New("aggregator is unavailable")
			}
			return errors.New("log file has not been created yet")
		case err != nil:
			return fmt.Errorf("open log: %w", err)
		}
		scanner := bufio.NewScanner(file)
		present := scanner.Scan()
		if present && kind == "aggregate" && strings.HasPrefix(scanner.Text(), "IP_TYPE|") {
			present = scanner.Scan()
		}
		file.Close()
		if !present && scanner.Err() == nil {
			fmt.Fprintln(cmd.OutOrStdout(), "No logged events.")
			if !follow {
				return nil
			}
		}
		if follow {
			args = append(args, "-F")
		}
		args = append(args, "--", path)
	}
	ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt)
	defer cancel()
	child := exec.CommandContext(ctx, executable, args...)
	child.Stdout, child.Stderr = cmd.OutOrStdout(), cmd.ErrOrStderr()
	err := child.Run()
	if ctx.Err() != nil {
		return nil
	}
	return err
}
