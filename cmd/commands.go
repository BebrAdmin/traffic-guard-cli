package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/dotX12/traffic-guard/internal/service"
	"github.com/mattn/go-isatty"
	"github.com/spf13/cobra"
)

func registerCommands(root, full, uninstall *cobra.Command) {
	const original = "original"
	const protection = "protection"
	const presetGroup = "presets"
	const monitoring = "monitoring"
	const diagnostics = "diagnostics"
	const maintenance = "maintenance"
	root.AddGroup(
		&cobra.Group{ID: original, Title: "Original commands"},
		&cobra.Group{ID: protection, Title: "Protection management"},
		&cobra.Group{ID: presetGroup, Title: "Presets"},
		&cobra.Group{ID: monitoring, Title: "Monitoring"},
		&cobra.Group{ID: diagnostics, Title: "Diagnostics"},
		&cobra.Group{ID: maintenance, Title: "Maintenance"},
	)
	full.GroupID = original
	uninstall.GroupID = original
	root.SetHelpCommandGroupID(maintenance)
	root.SetCompletionCommandGroupID(maintenance)
	root.Example = "  traffic-guard\n  sudo traffic-guard start comprehensive --enable-logging\n  traffic-guard logs ipv4 --lines 50"
	simple := func(name, short, group string, run func(*cobra.Command) error) *cobra.Command {
		command := &cobra.Command{Use: name, Short: short, GroupID: group, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error { return run(cmd) }}
		root.AddCommand(command)
		return command
	}
	simple("menu", "Open the interactive console", maintenance, func(cmd *cobra.Command) error { return runMenu(cmd, nil) }).Hidden = true
	simple("version", "Show the installed version", maintenance, func(cmd *cobra.Command) error { fmt.Fprintln(cmd.OutOrStdout(), version); return nil })
	simple("presets", "List available presets", presetGroup, func(cmd *cobra.Command) error {
		view := outputConsole(cmd.OutOrStdout())
		view.heading("PROFILES")
		for _, name := range []string{"antiscanner", "government", "comprehensive", "custom"} {
			view.field(name, profileName(name))
		}
		return nil
	})
	var sources []string
	var logging, runtimeOnly bool
	start := &cobra.Command{Use: "start [antiscanner|government|comprehensive|custom]", Short: "Apply a preset or the saved configuration", GroupID: protection, Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				if len(sources) > 0 {
					return errors.New("use start custom with -u")
				}
				p, err := loadProfile()
				if err != nil {
					return err
				}
				if cmd.Flags().Changed("enable-logging") {
					p.Logging = logging
				}
				if cmd.Flags().Changed("runtime-only") {
					p.RuntimeOnly = runtimeOnly
				}
				return apply(p)
			}
			p, err := selectProfile(args[0], sources, logging)
			if err != nil {
				return err
			}
			p.RuntimeOnly = runtimeOnly
			return apply(p)
		}}
	start.Flags().StringSliceVarP(&sources, "urls", "u", nil, "Custom sources (repeatable)")
	start.Flags().BoolVarP(&logging, "enable-logging", "l", true, "Enable packet logging (use =false to disable)")
	start.Flags().BoolVar(&runtimeOnly, "runtime-only", false, "Apply live rules only; scheduled logging requires systemd")
	start.ValidArgs = []string{"antiscanner", "government", "comprehensive", "custom"}
	root.AddCommand(start)
	simple("stop", "Detach live protection while retaining the profile and boot settings", protection, func(*cobra.Command) error { return stop() })
	for _, action := range []string{"restart", "update"} {
		simple(action, "Fetch and reapply the saved sources", protection, func(*cobra.Command) error { return reapply() })
	}
	simple("enable", "Enable protection restoration at boot", protection, func(*cobra.Command) error { return setBoot(true) })
	simple("disable", "Disable protection restoration at boot", protection, func(*cobra.Command) error { return setBoot(false) })
	var verbose bool
	status := simple("status", "Inspect live rules, sets, boot configuration and logging", monitoring, func(cmd *cobra.Command) error {
		printStatus(cmd.OutOrStdout(), verbose)
		return nil
	})
	status.Flags().BoolVarP(&verbose, "verbose", "v", false, "Show rule, set, unit and profile details")
	var network bool
	doctor := simple("doctor", "Diagnose installation without making changes", diagnostics, func(cmd *cobra.Command) error { return diagnose(cmd.OutOrStdout(), network) })
	doctor.Flags().BoolVar(&network, "network", false, "Download and validate sources from the saved profile")
	var yes bool
	reset := simple("reset", "Remove managed protection configuration; keep the executable and logs", maintenance, func(cmd *cobra.Command) error { return remove(cmd, yes, false, false) })
	reset.Flags().BoolVar(&yes, "yes", false, "Confirm without prompting")
	root.AddCommand(logCommand(false))
	aggregator := &cobra.Command{Use: "aggregator", Short: "Inspect the upstream log aggregator", GroupID: monitoring}
	aggregator.AddCommand(
		&cobra.Command{Use: "status", Short: "Show timer, last result and next trigger", Args: cobra.NoArgs, Run: func(cmd *cobra.Command, _ []string) { aggregatorStatus(cmd.OutOrStdout()) }},
		logCommand(true),
	)
	root.AddCommand(aggregator)
}

func stop() error { return withMutation(func() error { return firewall(false).Stop() }) }
func reapply() error {
	p, err := loadProfile()
	if err != nil {
		return err
	}
	return apply(p)
}
func savedPreset() string {
	p, err := loadProfile()
	if err != nil {
		return "Unavailable"
	}
	return profileName(p.Preset)
}
func printStatus(out io.Writer, detailed bool) {
	snapshot := firewall(false).Status()
	view := outputConsole(out)
	fmt.Fprintf(out, "TrafficGuard %s\n", version)
	view.heading("PROTECTION")
	view.field("Protection", snapshot.Protection)
	for i, family := range []service.FamilyStatus{snapshot.IPv4, snapshot.IPv6} {
		key := fmt.Sprintf("IPv%d", []int{4, 6}[i])
		if family.Entries != "Unavailable" {
			view.field(key, family.State, family.Entries+" entries")
		} else {
			view.field(key, family.State)
		}
	}
	view.field("Autostart", snapshot.Autostart)
	view.field("Saved preset", savedPreset())
	view.heading("LOGGING")
	view.field("Packet logging", snapshot.Logging)
	view.field("Log delivery", snapshot.Delivery)
	if detailed {
		firewall(false).PrintAggregator(out, snapshot.Timer, snapshot.Aggregator)
		snapshot.Move = firewall(false).Unit("antiscan-move-rules.service")
		for i, state := range []service.FamilyStatus{snapshot.IPv4, snapshot.IPv6} {
			family := []int{4, 6}[i]
			if state.State == "Unknown" || state.State == "Unavailable" {
				fmt.Fprintf(out, "IPv%d components: Unavailable\n", family)
				continue
			}
			fmt.Fprintf(out, "IPv%d chain=%t set=%t drop=%t log=%t hook=%s\n", family, state.Chain, state.Set, state.Drop, state.Log, service.Value(state.Parent))
		}
		fmt.Fprintf(out, "Restore unit: %s (%s)\nLegacy UFW reorder unit: %s (%s)\n",
			service.Value(snapshot.Restore["UnitFileState"]), service.Value(snapshot.Restore["Result"]),
			service.Value(snapshot.Move["UnitFileState"]), service.Value(snapshot.Move["Result"]))
		if saved, err := loadProfile(); err == nil {
			fmt.Fprintf(out, "Saved sources: %d\nSaved logging: %s\nRuntime-only profile: %t\n", len(saved.URLs), enabledWord(saved.Logging), saved.RuntimeOnly)
		}
	} else {
		view.field("Aggregator", service.AggregatorState(snapshot.Timer, snapshot.Aggregator))
	}
	for _, warning := range snapshot.Warnings {
		fmt.Fprintln(out, "Warning:", warning)
	}
}
func diagnose(out io.Writer, network bool) error {
	printStatus(out, true)
	p, err := loadProfile()
	if err != nil {
		fmt.Fprintln(out, "Unavailable   profile:", err)
	} else {
		fmt.Fprintln(out, "OK            saved profile")
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(out, "Warning       elevated privileges may be needed for netfilter inspection")
	}
	if network && err == nil {
		firewall(false).Doctor(out, p.URLs)
	} else {
		firewall(false).Doctor(out, nil)
	}
	return nil
}
func aggregatorStatus(out io.Writer) {
	f := firewall(false)
	f.PrintAggregator(out, f.Unit("antiscan-aggregate.timer"), f.Unit("antiscan-aggregate.service"))
}

func terminal(cmd *cobra.Command) bool {
	in, ok := cmd.InOrStdin().(*os.File)
	out, okOut := cmd.OutOrStdout().(*os.File)
	return ok && okOut && (isatty.IsTerminal(in.Fd()) || isatty.IsCygwinTerminal(in.Fd())) &&
		(isatty.IsTerminal(out.Fd()) || isatty.IsCygwinTerminal(out.Fd()))
}
func readLine(reader *bufio.Reader, out io.Writer, prompt string) (string, error) {
	fmt.Fprint(out, prompt)
	line, err := reader.ReadString('\n')
	return strings.TrimSpace(line), err
}
