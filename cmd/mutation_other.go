//go:build !linux

package main

import "errors"

func withMutation(func() error) error { return errors.New("firewall management requires Linux") }
