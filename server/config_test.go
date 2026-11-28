package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v3"
)

// buildCLIApp returns the real CLI app with its action replaced, so flag, env, and config file parsing can be tested
func buildCLIApp(action cli.ActionFunc) *cli.Command {
	app := newApp(context.Background())
	app.Action = action
	return app
}

// loadConfig runs the CLI with args and returns the loaded config, or the error from loading it
func loadConfig(t *testing.T, args ...string) (*Config, error) {
	t.Helper()
	var (
		cfg     *Config
		loadErr error
	)
	app := buildCLIApp(func(ctx context.Context, cmd *cli.Command) error {
		cfg, loadErr = loadConfigFromCLI(cmd)
		return nil
	})
	require.NoError(t, app.Run(context.Background(), append([]string{"authserver"}, args...)))
	return cfg, loadErr
}

func writeFile(t *testing.T, dir string, name string, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, []byte(content), 0644))
	return path
}

func TestConfigFromCLI(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		cfg, err := loadConfig(t)
		require.NoError(t, err)
		assert.False(t, cfg.PProfEnabled)
		assert.False(t, cfg.Auth.Bypass)
		assert.Nil(t, cfg.Auth.Google)
	})

	t.Run("flags", func(t *testing.T) {
		cfg, err := loadConfig(t,
			"--google-client-id", "flag-client-id",
			"--google-client-secret", "flag-client-secret",
			"--google-redirect-url", "https://auth.example.com/oauth/authorize",
			"--enable-pprof",
		)
		require.NoError(t, err)
		require.NotNil(t, cfg.Auth.Google)
		assert.Equal(t, "flag-client-id", cfg.Auth.Google.ClientID)
		assert.Equal(t, "flag-client-secret", cfg.Auth.Google.ClientSecret)
		assert.Equal(t, "https://auth.example.com/oauth/authorize", cfg.Auth.Google.RedirectURL)
		assert.True(t, cfg.PProfEnabled)
	})

	t.Run("env vars", func(t *testing.T) {
		t.Setenv("AUTH_GOOGLE_CLIENT_ID", "env-client-id")
		t.Setenv("AUTH_GOOGLE_CLIENT_SECRET", "env-client-secret")
		t.Setenv("AUTH_ENABLE_PPROF", "true")

		cfg, err := loadConfig(t)
		require.NoError(t, err)
		require.NotNil(t, cfg.Auth.Google)
		assert.Equal(t, "env-client-id", cfg.Auth.Google.ClientID)
		assert.Equal(t, "env-client-secret", cfg.Auth.Google.ClientSecret)
		// Default when not provided
		assert.Equal(t, "http://localhost:8080/oauth/authorize", cfg.Auth.Google.RedirectURL)
		assert.True(t, cfg.PProfEnabled)
	})

	t.Run("config file loading", func(t *testing.T) {
		configFile := writeFile(t, t.TempDir(), "config.json", `{
			"auth": {
				"google": {
					"client_id": "json-google-id",
					"client_secret": "json-google-secret",
					"redirect_url": "https://json.example.com/oauth/authorize"
				}
			},
			"enable_pprof": true
		}`)

		cfg, err := loadConfig(t, "--config", configFile)
		require.NoError(t, err)
		require.NotNil(t, cfg.Auth.Google)
		assert.Equal(t, "json-google-id", cfg.Auth.Google.ClientID)
		assert.Equal(t, "json-google-secret", cfg.Auth.Google.ClientSecret)
		assert.Equal(t, "https://json.example.com/oauth/authorize", cfg.Auth.Google.RedirectURL)
		assert.True(t, cfg.PProfEnabled)
	})

	t.Run("non existent config file error", func(t *testing.T) {
		app := buildCLIApp(func(ctx context.Context, cmd *cli.Command) error {
			_, err := loadConfigFromCLI(cmd)
			return err
		})
		err := app.Run(context.Background(), []string{"authserver", "--config", "/non/existent/config.json"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "config file '/non/existent/config.json' not found")
	})

	t.Run("secret files in config are read and trimmed", func(t *testing.T) {
		tmpDir := t.TempDir()
		idFile := writeFile(t, tmpDir, "client_id.txt", "file-client-id\n")
		secretFile := writeFile(t, tmpDir, "client_secret.txt", "file-client-secret\n")
		configFile := writeFile(t, tmpDir, "config.json", `{
			"auth": {
				"google": {
					"client_id_file": "`+filepath.ToSlash(idFile)+`",
					"client_secret_file": "`+filepath.ToSlash(secretFile)+`"
				}
			}
		}`)

		cfg, err := loadConfig(t, "--config", configFile)
		require.NoError(t, err)
		require.NotNil(t, cfg.Auth.Google)
		assert.Equal(t, "file-client-id", cfg.Auth.Google.ClientID)
		assert.Equal(t, "file-client-secret", cfg.Auth.Google.ClientSecret)
	})

	t.Run("flags override config file", func(t *testing.T) {
		configFile := writeFile(t, t.TempDir(), "config.json", `{
			"auth": {
				"google": {
					"client_id": "json-client-id",
					"client_secret": "json-client-secret"
				}
			},
			"enable_pprof": false
		}`)

		cfg, err := loadConfig(t,
			"--config", configFile,
			"--google-client-id", "override-client-id",
			"--enable-pprof",
		)
		require.NoError(t, err)
		assert.Equal(t, "override-client-id", cfg.Auth.Google.ClientID)
		assert.Equal(t, "json-client-secret", cfg.Auth.Google.ClientSecret)
		assert.True(t, cfg.PProfEnabled)
	})

	t.Run("bypass auth", func(t *testing.T) {
		cfg, err := loadConfig(t, "--bypass-auth")
		require.NoError(t, err)
		assert.True(t, cfg.Auth.Bypass)
		assert.Nil(t, cfg.Auth.Google)
	})

	invalid := []struct {
		name string
		args []string
		err  string
	}{
		{"bypass with google", []string{"--bypass-auth", "--google-client-id", "id", "--google-client-secret", "secret"}, "bypass-auth cannot be combined"},
		{"google id without secret", []string{"--google-client-id", "id"}, "google-client-id and google-client-secret must be provided together"},
		{"google secret without id", []string{"--google-client-secret", "secret"}, "google-client-id and google-client-secret must be provided together"},
		{"missing secret file", []string{"--google-client-id", "id", "--google-client-secret-file", "/non/existent/secret"}, "failed to read google-client-secret-file"},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadConfig(t, tc.args...)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.err)
		})
	}
}
