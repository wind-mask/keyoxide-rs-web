//go:build !js

package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"time"
)

func matrixAccessToken() string {
	return os.Getenv("MATRIX_ACCESS_TOKEN")
}

// 本地运行时解析域名并拒绝指向私网的地址，避免 profile URI 造成 SSRF。
func NewASPEHTTPClient() *http.Client {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			dialer := &net.Dialer{Timeout: 8 * time.Second}
			var lastErr error
			for _, ip := range ips {
				if blockedASPEIP(ip) {
					continue
				}
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, errors.New("ASPE 域名解析到了不允许访问的地址")
		},
	}
	return &http.Client{
		Transport: transport,
		Timeout:   15 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("ASPE 请求不允许重定向")
		},
	}
}

func blockedASPEIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}
