// MIT License
//
// Copyright (c) 2024 CrowdStrike
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package falcon

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-installer/pkg/utils"
)

// TestProvisioningTokenDebugLogRedactsToken checks that a provisioning token logged the way
// GetProvisioningToken logs it does not reach the debug log.
//
// Not parallel: it replaces the process-wide default slog logger.
func TestProvisioningTokenDebugLogRedactsToken(t *testing.T) {
	const token = "TEST-PROV-TOKEN" //nolint:gosec // G101 - fake token for the test

	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	slog.Debug("Found suitable Falcon installation token", "Token", utils.RedactSecret(token))

	logged := buf.String()
	if strings.Contains(logged, token) {
		t.Errorf("provisioning token leaked into debug log:\n%s", logged)
	}
	if !strings.Contains(logged, "[REDACTED]") {
		t.Errorf("debug log missing redacted token placeholder:\n%s", logged)
	}
}

func TestExtractSemver(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"LTS suffix", "7.32.20403 (LTS)", "7.32.20403"},
		{"N-1 suffix", "7.31.19999 (N-1)", "7.31.19999"},
		{"arbitrary string suffix", "7.31.1234 some_string", "7.31.1234"},
		{"no suffix", "7.32.20403", "7.32.20403"},
		{"empty string", "", ""},
		{"multiple spaces before suffix", "7.32.20403  (LTS)", "7.32.20403"},
		{"no match returns original", "invalid", "invalid"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := extractSemver(tt.input)
			if result != tt.expected {
				t.Errorf("extractSemver(%q) = %q, want %q", tt.input, result, tt.expected)
			}
		})
	}
}

func TestSensorInstallerFilter(t *testing.T) {
	tests := []struct {
		name          string
		osName        string
		osVersion     string
		arch          string
		sensorVersion string
		expected      string
	}{
		{"Amazon Linux 2023 arm64 matches the arm64 suffix", "amzn", "2023", "arm64", "", `os:~"Amazon Linux"+os_version:"2023 - arm64"+architectures:"arm64"`},
		{"Amazon Linux 2023 x86_64 matches exactly", "amzn", "2023", "x86_64", "", `os:~"Amazon Linux"+os_version:"2023"+architectures:"x86_64"`},
		{"Amazon Linux 2 arm64 matches exactly with suffix", "amzn", "2", "arm64", "", `os:~"Amazon Linux"+os_version:"2 - arm64"+architectures:"arm64"`},
		{"Enterprise Linux uses wildcards", "rhel", "9", "x86_64", "", `os:~"*RHEL*"+os_version:"*9*"+architectures:"x86_64"`},
		{"sensor version suffix is removed", "ubuntu", "22", "x86_64", "7.32.20403 (LTS)", `os:~"ubuntu"+os_version:"*22*"+architectures:"x86_64"+version:"7.32.20403"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := sensorInstallerFilter(tt.osName, tt.osVersion, tt.arch, tt.sensorVersion)
			if result != tt.expected {
				t.Errorf("sensorInstallerFilter(%q, %q, %q, %q) = %q, want %q", tt.osName, tt.osVersion, tt.arch, tt.sensorVersion, result, tt.expected)
			}
		})
	}
}
