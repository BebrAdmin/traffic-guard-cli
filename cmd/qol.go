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

func registerQoL(root, full, uninstall *cobra.Command) {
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
	simple("menu", "Open the interactive console", maintenance, func(cmd *cobra.Command) error { return runMenu(cmd, nil) })
	simple("version", "Show the installed version", maintenance, func(cmd *cobra.Command) error { fmt.Fprintln(cmd.OutOrStdout(), version); return nil })
	simple("presets", "List available presets", presetGroup, func(cmd *cobra.Command) error {
		fmt.Fprintln(cmd.OutOrStdout(), "antiscanner    Antiscanner\ngovernment     Government networks\ncomprehensive Both public feeds\ncustom        User sources (-u URL)")
		return nil
	})
	var sources []string
	var logging bool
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
				return apply(p, false)
			}
			p, err := selectProfile(args[0], sources, logging)
			if err != nil {
				return err
			}
			return apply(p, false)
		}}
	start.Flags().StringSliceVarP(&sources, "urls", "u", nil, "Custom sources (repeatable)")
	start.Flags().BoolVarP(&logging, "enable-logging", "l", true, "Enable packet logging (use =false to disable)")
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
	return apply(p, false)
}
func savedPreset() string {
	p, err := loadProfile()
	if err != nil {
		return "Unavailable"
	}
	return p.Preset
}
func printStatus(out io.Writer, detailed bool) {
	snapshot := firewall(false).Status()
	fmt.Fprintf(out, "TrafficGuard %s\nProtection: %s\nIPv4: %s (%s entries)\nIPv6: %s (%s entries)\nAutostart: %s\nPacket logging rules: %s\nSaved preset: %s\n",
		version, snapshot.Protection, snapshot.IPv4.State, snapshot.IPv4.Entries, snapshot.IPv6.State, snapshot.IPv6.Entries, snapshot.Autostart, snapshot.Logging, savedPreset())
	service.PrintAggregator(out, snapshot.Timer, snapshot.Aggregator)
	if detailed {
		for i, state := range []service.FamilyStatus{snapshot.IPv4, snapshot.IPv6} {
			family := []int{4, 6}[i]
			if state.State == "Unknown" {
				fmt.Fprintf(out, "IPv%d components: Unavailable\n", family)
				continue
			}
			fmt.Fprintf(out, "IPv%d chain=%t set=%t drop=%t log=%t hook=%s\n", family, state.Chain, state.Set, state.Drop, state.Log, service.Value(state.Parent))
		}
		fmt.Fprintf(out, "Restore unit: %s (%s)\nLegacy UFW reorder unit: %s (%s)\n",
			service.Value(snapshot.Restore["UnitFileState"]), service.Value(snapshot.Restore["Result"]),
			service.Value(snapshot.Move["UnitFileState"]), service.Value(snapshot.Move["Result"]))
		if saved, err := loadProfile(); err == nil {
			fmt.Fprintf(out, "Saved source count: %d; logging requested: %t\n", len(saved.URLs), saved.Logging)
		}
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
	service.PrintAggregator(out, f.Unit("antiscan-aggregate.timer"), f.Unit("antiscan-aggregate.service"))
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
func menuConfirm(reader *bufio.Reader, out io.Writer, prompt string) bool {
	line, err := readLine(reader, out, prompt+" [y/N] ")
	return err == nil && (strings.EqualFold(line, "y") || strings.EqualFold(line, "yes"))
}

func choosePreset(reader *bufio.Reader, out io.Writer) error {
	fmt.Fprintln(out, "1 Antiscanner\n2 Government networks\n3 Comprehensive\n4 Custom sources\n0 Back")
	value, err := readLine(reader, out, "Preset: ")
	if err != nil || value == "0" {
		return err
	}
	names := map[string]string{"1": "antiscanner", "2": "government", "3": "comprehensive", "4": "custom"}
	name, ok := names[value]
	if !ok {
		return errors.New("unknown preset choice")
	}
	var sources []string
	if name == "custom" {
		input, err := readLine(reader, out, "Sources (space separated): ")
		if err != nil {
			return err
		}
		sources = strings.Fields(input)
	}
	answer, err := readLine(reader, out, "Enable logging? [Y/n] ")
	if err != nil {
		return err
	}
	var logging bool
	switch strings.ToLower(answer) {
	case "", "y", "yes":
		logging = true
	case "n", "no":
		logging = false
	default:
		return errors.New("enter y or n")
	}
	p, err := selectProfile(name, sources, logging)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Preset: %s | Logging: %t\n", p.Preset, p.Logging)
	for _, src := range p.URLs {
		fmt.Fprintf(out, "  %q\n", src)
	}
	if menuConfirm(reader, out, "Apply this configuration?") {
		return apply(p, false)
	}
	return nil
}

func runMenu(cmd *cobra.Command, _ []string) error {
	if !terminal(cmd) {
		return cmd.Root().Help()
	}
	reader := bufio.NewReader(cmd.InOrStdin())
	out := cmd.OutOrStdout()
	for {
		title := "TrafficGuard"
		if _, plain := os.LookupEnv("NO_COLOR"); !plain && os.Getenv("TERM") != "" && os.Getenv("TERM") != "dumb" {
			title = "\x1b[1;36m" + title + "\x1b[0m"
		}
		fmt.Fprintln(out, "\n"+title)
		printStatus(out, false)
		fmt.Fprintln(out, "\nProtection\n 1 Apply preset   2 Stop   5 Update\n 3 Enable boot    4 Disable boot\nMonitoring\n 6 Status   7 CSV live   8 IPv4 live   9 IPv6 live\n 10 Aggregator\nMaintenance\n 11 Doctor   12 Reset   13 Uninstall   0 Exit")
		value, err := readLine(reader, out, "Select: ")
		if errors.Is(err, io.EOF) || value == "0" {
			return nil
		}
		if err != nil {
			return err
		}
		switch value {
		case "1":
			err = choosePreset(reader, out)
		case "2":
			if menuConfirm(reader, out, "Detach the live protection rules?") {
				err = stop()
			}
		case "3":
			err = setBoot(true)
		case "4":
			if menuConfirm(reader, out, "Disable boot restoration?") {
				err = setBoot(false)
			}
		case "5":
			err = reapply()
		case "6":
			printStatus(out, true)
		case "7":
			err = showLogs(cmd, "aggregate", 50, true)
		case "8":
			err = showLogs(cmd, "ipv4", 50, true)
		case "9":
			err = showLogs(cmd, "ipv6", 50, true)
		case "10":
			aggregatorStatus(out)
			err = showLogs(cmd, "service", 20, false)
		case "11":
			err = diagnose(out, false)
		case "12":
			if menuConfirm(reader, out, "Remove managed protection configuration?") {
				err = cleanup(false, false)
			}
		case "13":
			if menuConfirm(reader, out, "Remove managed system components?") {
				binary := menuConfirm(reader, out, "Also remove the installed executable?")
				logs := menuConfirm(reader, out, "Also remove TrafficGuard logs?")
				err = cleanup(logs, binary)
				if err == nil && binary {
					return nil
				}
			}
		default:
			fmt.Fprintln(out, "Unknown option")
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			fmt.Fprintln(cmd.ErrOrStderr(), err)
		}
	}
}
