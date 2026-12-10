package service

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/dotX12/traffic-guard/internal/domain"

	"github.com/rs/zerolog"
)

// Downloader handles downloading subnet lists from URLs
type Downloader struct {
	logger     zerolog.Logger
	httpClient *http.Client
}

// NewDownloader creates a new downloader service
func NewDownloader(logger zerolog.Logger) *Downloader {
	return &Downloader{
		logger: logger,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

// Download fetches subnets from multiple URLs and returns a NetworkList
func (d *Downloader) Download(urls []string) (*domain.NetworkList, error) {
	d.logger.Info().Int("url_count", len(urls)).Msg("Началась загрузка списков подсетей")

	networks := domain.NewNetworkList()
	seenSubnets := make(map[string]bool)

	for i, url := range urls {
		d.logger.Info().
			Int("index", i+1).
			Int("total", len(urls)).
			Str("url", url).
			Msg("Загрузка списка подсетей")

		subnets, err := d.downloadSingle(url)
		if err != nil {
			return nil, fmt.Errorf("source %d: %w", i+1, err)
		}
		added := 0
		usable := false
		for line, text := range subnets {
			token, _, _ := strings.Cut(text, "#")
			token = strings.TrimSpace(token)
			if token == "" {
				continue
			}
			prefix, err := netip.ParsePrefix(token)
			if err != nil {
				addr, addrErr := netip.ParseAddr(token)
				if addrErr != nil || addr.Zone() != "" {
					return nil, fmt.Errorf("source %d line %d: invalid IP or CIDR", i+1, line+1)
				}
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			}
			if prefix.Bits() == 0 || prefix.Addr().Is4In6() {
				return nil, fmt.Errorf("source %d line %d: unsupported prefix", i+1, line+1)
			}
			usable = true
			subnet := prefix.Masked().String()
			if seenSubnets[subnet] {
				continue
			}
			seenSubnets[subnet] = true
			networks.Add(subnet, prefix.Addr().Is6())
			added++
		}
		if !usable {
			return nil, fmt.Errorf("source %d contains no addresses", i+1)
		}

		d.logger.Info().
			Int("added", added).
			Str("url", url).
			Msg("Загрузка списка подсетей завершена")
	}

	d.logger.Info().
		Int("ipv4_count", networks.IPv4Count()).
		Int("ipv6_count", networks.IPv6Count()).
		Int("total", networks.TotalCount()).
		Msg("Загрузка завершена")

	return networks, nil
}

// downloadSingle downloads subnets from a single URL
func (d *Downloader) downloadSingle(source string) ([]string, error) {
	u, err := url.Parse(source)
	if err != nil {
		return nil, err
	}
	var reader io.ReadCloser
	if u.Scheme == "file" && u.Host == "" && strings.HasPrefix(u.Path, "/") {
		reader, err = os.Open(u.Path)
	} else {
		var resp *http.Response
		resp, err = d.httpClient.Get(source)
		if err == nil {
			reader = resp.Body
			if resp.StatusCode != http.StatusOK {
				reader.Close()
				return nil, fmt.Errorf("unexpected status code: %d", resp.StatusCode)
			}
		}
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	bounded := &io.LimitedReader{R: reader, N: (16 << 20) + 1}

	subnets := make([]string, 0)
	scanner := bufio.NewScanner(bounded)

	for scanner.Scan() {
		subnets = append(subnets, scanner.Text())
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	if bounded.N == 0 {
		return nil, fmt.Errorf("source exceeds 16 MiB")
	}
	return subnets, nil
}
