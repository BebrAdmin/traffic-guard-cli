package main

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"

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
		if _, err := os.Stat(path); os.IsNotExist(err) {
			return fmt.Errorf("%s is unavailable; enable packet logging and wait for the first records", path)
		} else if err != nil {
			return err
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
