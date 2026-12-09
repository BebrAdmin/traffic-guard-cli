//go:build !linux

package service

func monotonicRemaining(uint64) string { return "Unavailable" }
