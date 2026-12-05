package config

import (
	"log/slog"
	"strings"
	"testing"
)

func TestLoadFromEnv(t *testing.T) {
	tests := []struct {
		name    string
		env     map[string]string
		wantErr string
		check   func(t *testing.T, cfg Config)
	}{
		{
			name: "defaults",
			env:  map[string]string{},
			check: func(t *testing.T, cfg Config) {
				if cfg.Port != 8080 {
					t.Fatalf("Port = %d, want 8080", cfg.Port)
				}
				if cfg.LogLevel != slog.LevelInfo {
					t.Fatalf("LogLevel = %v, want info", cfg.LogLevel)
				}
				if cfg.HandsMode != "local" || cfg.StateStoreMode != "memory" {
					t.Fatalf("unexpected modes: hands=%q state=%q", cfg.HandsMode, cfg.StateStoreMode)
				}
				if cfg.HarnessBin != "agy" || len(cfg.HarnessArgs) != 1 || cfg.HarnessArgs[0] != "acp" {
					t.Fatalf("unexpected harness config: bin=%q args=%v", cfg.HarnessBin, cfg.HarnessArgs)
				}
			},
		},
		{
			name: "custom cloudrun settings",
			env: map[string]string{
				"PORT":                   "9090",
				"LOG_LEVEL":              "debug",
				"HANDS_MODE":             "cloudrun",
				"SANDBOX_TEMPLATE":       "hands-custom",
				"SANDBOX_BIN":            "/bin/sandbox",
				"SANDBOX_WORKSPACE_ROOT": "/workspaces",
				"STATE_STORE_MODE":       "geap",
				"HARNESS_BIN":            "pi-acp",
				"HARNESS_ARGS":           "--stdio --sandbox",
			},
			check: func(t *testing.T, cfg Config) {
				if cfg.Port != 9090 || cfg.LogLevel != slog.LevelDebug {
					t.Fatalf("unexpected port/level: %d / %v", cfg.Port, cfg.LogLevel)
				}
				if cfg.HandsMode != "cloudrun" || cfg.SandboxTemplate != "hands-custom" {
					t.Fatalf("unexpected hands config: %+v", cfg)
				}
				if cfg.StateStoreMode != "geap" || len(cfg.HarnessArgs) != 2 {
					t.Fatalf("unexpected state/harness config: %+v", cfg)
				}
			},
		},
		{
			name:    "invalid port",
			env:     map[string]string{"PORT": "not-a-number"},
			wantErr: "invalid PORT",
		},
		{
			name:    "port out of range",
			env:     map[string]string{"PORT": "70000"},
			wantErr: "invalid PORT",
		},
		{
			name:    "invalid log level",
			env:     map[string]string{"LOG_LEVEL": "verbose"},
			wantErr: "invalid LOG_LEVEL",
		},
		{
			name:    "invalid hands mode",
			env:     map[string]string{"HANDS_MODE": "docker"},
			wantErr: "invalid HANDS_MODE",
		},
		{
			name:    "invalid state store mode",
			env:     map[string]string{"STATE_STORE_MODE": "sqlite"},
			wantErr: "invalid STATE_STORE_MODE",
		},
		{
			name: "warn and error log levels",
			env:  map[string]string{"LOG_LEVEL": "warn"},
			check: func(t *testing.T, cfg Config) {
				if cfg.LogLevel != slog.LevelWarn {
					t.Fatalf("LogLevel = %v, want warn", cfg.LogLevel)
				}
			},
		},
		{
			name: "error log level",
			env:  map[string]string{"LOG_LEVEL": "error"},
			check: func(t *testing.T, cfg Config) {
				if cfg.LogLevel != slog.LevelError {
					t.Fatalf("LogLevel = %v, want error", cfg.LogLevel)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadFromEnv(func(k string) string { return tc.env[k] })
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want substring %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.check != nil {
				tc.check(t, cfg)
			}
		})
	}
}
