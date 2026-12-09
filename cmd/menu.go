package main

import (
	"bufio"
	"errors"
	"fmt"
	"github.com/mattn/go-isatty"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/dotX12/traffic-guard/internal/service"
	"github.com/spf13/cobra"
)

type console struct {
	cmd        *cobra.Command
	in         *bufio.Reader
	out        io.Writer
	color      bool
	alternate  bool
	interrupts chan os.Signal
}

func outputConsole(out io.Writer) console {
	file, ok := out.(*os.File)
	term := os.Getenv("TERM")
	_, plain := os.LookupEnv("NO_COLOR")
	ansi := ok && (isatty.IsTerminal(file.Fd()) || isatty.IsCygwinTerminal(file.Fd())) && term != "" && term != "dumb"
	return console{out: out, color: ansi && !plain, alternate: ansi}
}
func (c console) screen(code string) {
	if c.alternate {
		fmt.Fprint(c.out, code)
	}
}
func (c console) redraw() { c.screen("\x1b[2J\x1b[H") }
func (c console) external(run func() error) error {
	c.screen("\x1b[?1049l")
	defer c.screen("\x1b[?1049h")
	return run()
}
func (c console) result(title string, run func() error) error {
	return c.external(func() error {
		c.heading(title)
		if err := run(); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, exitMenu) {
				return err
			}
			fmt.Fprintln(c.cmd.ErrOrStderr(), c.paint("31", "Error: ")+err.Error())
		}
		_, err := readLine(c.in, c.out, "\n Press Enter to return... ")
		return err
	})
}
func (c console) viewLogs(stream string) error {
	return c.external(func() error {
		signal.Stop(c.interrupts)
		err := showLogs(c.cmd, stream, 50, true)
		signal.Notify(c.interrupts, os.Interrupt, syscall.SIGTERM)
		return err
	})
}

type choice struct {
	label       string
	detail      string
	destructive bool
	run         func() error
}

var exitMenu = errors.New("exit menu")

func (c console) paint(code, value string) string {
	if !c.color {
		return value
	}
	return "\x1b[" + code + "m" + value + "\x1b[0m"
}
func (c console) heading(value string) { fmt.Fprintln(c.out, "\n"+c.paint("36", value)) }
func (c console) field(key, value string, detail ...string) {
	shade := "90"
	switch value {
	case "Active", "Enabled", "Healthy", "Success":
		shade = "32"
	case "Partial", "Pending", "Unknown", "Warning":
		shade = "33"
	case "Failed", "Error":
		shade = "31"
	}
	fmt.Fprintf(c.out, " %-16s %s", key, c.paint(shade, value))
	if len(detail) > 0 {
		fmt.Fprint(c.out, " ("+detail[0]+")")
	}
	fmt.Fprintln(c.out)
}
func (c console) pick(items []choice, back string) (int, error) {
	for index, item := range items {
		label := item.label
		if item.destructive {
			label = c.paint("31", label)
		}
		fmt.Fprintf(c.out, "  %s %s\n", c.paint("36", fmt.Sprintf("%d.", index+1)), label)
		if item.detail != "" {
			fmt.Fprintln(c.out, "     "+c.paint("90", item.detail))
		}
	}
	fmt.Fprintf(c.out, "\n  %s %s\n\n", c.paint("36", "0."), back)
	return c.readChoice(len(items))
}

func (c console) readChoice(max int) (int, error) {
	for {
		value, err := readLine(c.in, c.out, " Select an option: ")
		if err != nil {
			return 0, err
		}
		n, err := strconv.Atoi(value)
		if err == nil && n >= 0 && n <= max {
			return n, nil
		}
		fmt.Fprintln(c.out, " Choose a listed number.")
	}
}
func (c console) submenu(title string, items []choice) error {
	for {
		c.redraw()
		c.heading(title)
		fmt.Fprintln(c.out)
		n, err := c.pick(items, "Back")
		if err != nil || n == 0 {
			return err
		}
		if err = items[n-1].run(); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, exitMenu) {
				return err
			}
			if err = c.result("TrafficGuard", func() error { return err }); err != nil {
				return err
			}
		}
	}
}
func (c console) confirm(label string) (bool, error) {
	line, err := readLine(c.in, c.out, label+" [y/N] ")
	return strings.EqualFold(line, "y") || strings.EqualFold(line, "yes"), err
}

func (c console) applyProfile(p profile) error {
	fmt.Fprintf(c.out, "\n Profile: %s\n Sources: %d\n Logging: %s\n", profileName(p.Preset), len(p.URLs), enabledWord(p.Logging))
	if p.RuntimeOnly {
		fmt.Fprintln(c.out, " Mode: Runtime only")
	}
	yes, err := c.confirm(" Apply this profile?")
	if err != nil || !yes {
		return err
	}
	return c.result("Apply protection profile", func() error { return apply(p) })
}
func profileName(name string) string {
	switch name {
	case "antiscanner":
		return "Antiscanner"
	case "government":
		return "Government networks"
	case "comprehensive":
		return "Comprehensive"
	case "custom":
		return "Custom"
	default:
		return "Unavailable"
	}
}
func enabledWord(value bool) string {
	if value {
		return "Enabled"
	}
	return "Disabled"
}
func (c console) profileMenu() error {
	c.redraw()
	c.heading("Protection profile")
	fmt.Fprintln(c.out, " Current:", savedPreset())
	options := []choice{}
	for _, option := range []struct{ name, hint string }{
		{"antiscanner", "Known scanner networks"}, {"government", "Government networks blocklist"},
		{"comprehensive", "Both public blocklists"}, {"custom", "User-defined sources"},
	} {
		options = append(options, choice{label: profileName(option.name), detail: option.hint, run: func() error {
			var sources []string
			if option.name == "custom" {
				line, err := readLine(c.in, c.out, " Sources (space-separated URLs): ")
				if err != nil {
					return err
				}
				sources = strings.Fields(line)
			}
			line, err := readLine(c.in, c.out, " Enable logging? [Y/n] ")
			if err != nil {
				return err
			}
			var logging bool
			switch strings.ToLower(line) {
			case "", "y", "yes":
				logging = true
			case "n", "no":
			default:
				return errors.New("enter y or n")
			}
			p, err := selectProfile(option.name, sources, logging)
			if err != nil {
				return err
			}
			return c.applyProfile(p)
		}})
	}
	if p, err := loadProfile(); err == nil {
		options = append(options, choice{label: "Reapply saved profile", run: func() error { return c.applyProfile(p) }})
	}
	idx, err := c.pick(options, "Back")
	if err != nil || idx == 0 {
		return err
	}
	return options[idx-1].run()
}
func (c console) stopMenu() error {
	c.redraw()
	c.heading("Stop protection")
	items := []choice{
		{label: "Stop temporarily", detail: "Keep automatic restoration", run: stop},
		{label: "Stop persistently", detail: "Disable automatic restoration", run: stopPersistently},
	}
	idx, err := c.pick(items, "Back")
	if err != nil || idx == 0 {
		return err
	}
	item := items[idx-1]
	yes, err := c.confirm(" " + item.label + "?")
	if err != nil || !yes {
		return err
	}
	return c.result(item.label, item.run)
}
func (c console) bootMenu() error {
	for {
		state := firewall(false).Status().Autostart
		c.redraw()
		c.heading("Autostart")
		fmt.Fprintln(c.out, " State:", state)
		var items []choice
		switch state {
		case "Enabled", "Partial":
			items = append(items, choice{label: "Disable autostart", run: func() error {
				yes, err := c.confirm(" Disable automatic restoration?")
				if err != nil || !yes {
					return err
				}
				return c.result("Disable autostart", func() error { return setBoot(false) })
			}})
		case "Disabled":
			items = append(items, choice{label: "Enable autostart", run: func() error { return c.result("Enable autostart", func() error { return setBoot(true) }) }})
		}
		idx, err := c.pick(items, "Back")
		if err != nil || idx == 0 {
			return err
		}
		if err = items[idx-1].run(); err != nil {
			return err
		}
	}
}
func (c console) logsMenu() error {
	var items []choice
	for _, stream := range []struct{ name, key string }{
		{"Aggregated statistics (CSV)", "aggregate"}, {"IPv4 packet logs", "ipv4"}, {"IPv6 packet logs", "ipv6"}, {"Aggregator journal", "service"},
	} {
		items = append(items, choice{label: stream.name, run: func() error { return c.viewLogs(stream.key) }})
	}
	items = append(items, choice{label: "Aggregator status", run: func() error { return c.result("Aggregator", func() error { aggregatorStatus(c.out); return nil }) }})
	return c.submenu("Logs", items)
}
func (c console) maintenanceMenu() error {
	return c.submenu("Maintenance", []choice{
		{label: "Reset protection configuration", detail: "Keep the program and its logs", destructive: true, run: func() error {
			yes, err := c.confirm(" Reset protection configuration?")
			if err != nil || !yes {
				return err
			}
			return c.result("Reset protection", func() error { return cleanup(false, false) })
		}},
		{label: "Completely remove TrafficGuard", detail: "Remove protection and the program", destructive: true, run: func() error {
			logs, err := c.confirm(" Also delete TrafficGuard logs?")
			if err != nil {
				return err
			}
			yes, err := c.confirm(" Completely remove TrafficGuard?")
			if err != nil || !yes {
				return err
			}
			if err = cleanup(logs, true); err != nil {
				return err
			}
			return exitMenu
		}},
	})
}
func (c console) mainSummary(snapshot service.Status) {
	fmt.Fprintf(c.out, "\n %s  %s\n\n", c.paint("36", "TrafficGuard"), c.paint("90", "v"+strings.TrimPrefix(version, "v")))
	c.field("Protection", snapshot.Protection)
	c.field("Autostart", snapshot.Autostart)
	c.field("Profile", savedPreset())
	fmt.Fprintln(c.out)
	c.field("IPv4 networks", snapshot.IPv4.Entries)
	c.field("IPv6 networks", snapshot.IPv6.Entries)
	fmt.Fprintln(c.out)
	c.field("Logging", snapshot.Logging)
	c.field("Aggregator", service.AggregatorState(snapshot.Timer, snapshot.Aggregator))
	for _, warning := range snapshot.Warnings {
		fmt.Fprintln(c.out, c.paint("33", " Warning: ")+warning)
	}
}

func runMenu(cmd *cobra.Command, _ []string) error {
	if !terminal(cmd) {
		return cmd.Root().Help()
	}
	c := outputConsole(cmd.OutOrStdout())
	c.cmd, c.in = cmd, bufio.NewReader(cmd.InOrStdin())
	c.interrupts = make(chan os.Signal, 1)
	signal.Notify(c.interrupts, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(c.interrupts)
	done := make(chan struct{})
	defer close(done)
	c.screen("\x1b[?1049h")
	defer c.screen("\x1b[?1049l")
	go func() {
		select {
		case sig := <-c.interrupts:
			c.screen("\x1b[?1049l")
			if sig == syscall.SIGTERM {
				os.Exit(143)
			}
			os.Exit(130)
		case <-done:
		}
	}()
	items := []choice{
		{label: "Apply protection profile", run: c.profileMenu},
		{label: "Stop protection", run: c.stopMenu},
		{label: "Update blocklists", run: func() error { return c.result("Update blocklists", reapply) }},
		{label: "Manage autostart", run: c.bootMenu},
		{label: "Detailed status", run: func() error {
			return c.result("Detailed status", func() error { printStatus(c.out, true); return nil })
		}},
		{label: "View logs", run: c.logsMenu},
		{label: "Diagnostics", run: func() error { return c.result("Diagnostics", func() error { return diagnose(c.out, false) }) }},
		{label: "Reset / Uninstall", destructive: true, run: c.maintenanceMenu},
	}
	for {
		c.redraw()
		c.mainSummary(firewall(false).Status())
		for i, item := range items {
			switch i {
			case 0:
				c.heading("PROTECTION")
			case 4:
				c.heading("MONITORING")
			case 7:
				c.heading("MAINTENANCE")
			}
			label := item.label
			if item.destructive {
				label = c.paint("31", label)
			}
			fmt.Fprintf(c.out, "  %s %s\n", c.paint("36", fmt.Sprintf("%d.", i+1)), label)
		}
		fmt.Fprintf(c.out, "\n  %s Exit\n\n", c.paint("36", "0."))
		idx, err := c.readChoice(len(items))
		if errors.Is(err, io.EOF) || idx == 0 && err == nil {
			return nil
		}
		if err != nil {
			return err
		}
		err = items[idx-1].run()
		if errors.Is(err, io.EOF) || errors.Is(err, exitMenu) {
			return nil
		}
		if err != nil {
			if err = c.result("TrafficGuard", func() error { return err }); err != nil {
				return nil
			}
		}
	}
}
