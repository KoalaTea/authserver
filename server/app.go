package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"

	altsrc "github.com/urfave/cli-altsrc/v3"
	jsonaltsrc "github.com/urfave/cli-altsrc/v3/json"
	validation "github.com/urfave/cli-validation"
	cli "github.com/urfave/cli/v3"
)

func init() {
	configureLogging(os.Stderr)
}

func newApp(ctx context.Context) (app *cli.Command) {
	var configFilePath string
	// shutdownTracing is set in Before when tracing is enabled and called in After to flush traces
	var shutdownTracing func(context.Context) error

	jsonSourcer := altsrc.NewStringPtrSourcer(&configFilePath)

	jsonValSrc := func(keyPath string) cli.ValueSource {
		return jsonaltsrc.JSON(keyPath, jsonSourcer)
	}

	app = &cli.Command{
		Name:    "AuthServer",
		Usage:   "A simple authentication server",
		Version: Version,
		Action: func(ctx context.Context, cmd *cli.Command) error {
			return runServer(ctx, cmd)
		},
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:        "config",
				Aliases:     []string{"c"},
				Usage:       "path to JSON config file",
				Destination: &configFilePath,
				Sources:     cli.EnvVars("AUTH_CONFIG", "CONFIG_FILE"),
			},
			&cli.StringFlag{
				Name:    "ca",
				Usage:   "Certificate Authority certificate string or path",
				Sources: cli.NewValueSourceChain(cli.EnvVar("AUTH_CA"), jsonValSrc("certificates.ca")),
			},
			&cli.StringFlag{
				Name:    "ca-priv-key",
				Usage:   "Certificate Authority private key string or path",
				Sources: cli.NewValueSourceChain(cli.EnvVar("AUTH_CA_PRIV_KEY"), jsonValSrc("certificates.ca_priv_key")),
			},
			&cli.BoolFlag{
				Name:    "enable-pprof",
				Usage:   "Enable performance profiling (pprof)",
				Sources: cli.NewValueSourceChain(cli.EnvVar("AUTH_ENABLE_PPROF"), jsonValSrc("enable_pprof")),
			},
			// Authentication: bypass or google. If neither, no login routes are registered.
			&cli.BoolFlag{
				Name:    "bypass-auth",
				Usage:   "Bypass authentication, all requests act as the first user. Cannot be combined with other auth methods",
				Sources: cli.NewValueSourceChain(cli.EnvVar("AUTH_BYPASS_AUTH"), jsonValSrc("auth.bypass")),
			},
			&cli.StringFlag{
				Name:    "google-client-id",
				Usage:   "Google OAuth client ID, enables Google login",
				Sources: cli.NewValueSourceChain(cli.EnvVar("AUTH_GOOGLE_CLIENT_ID"), jsonValSrc("auth.google.client_id")),
			},
			&cli.StringFlag{
				Name:    "google-client-id-file",
				Usage:   "Path to file containing the Google OAuth client ID",
				Sources: cli.NewValueSourceChain(cli.EnvVar("AUTH_GOOGLE_CLIENT_ID_FILE"), jsonValSrc("auth.google.client_id_file")),
			},
			&cli.StringFlag{
				Name:    "google-client-secret",
				Usage:   "Google OAuth client secret",
				Sources: cli.NewValueSourceChain(cli.EnvVar("AUTH_GOOGLE_CLIENT_SECRET"), jsonValSrc("auth.google.client_secret")),
			},
			&cli.StringFlag{
				Name:    "google-client-secret-file",
				Usage:   "Path to file containing the Google OAuth client secret",
				Sources: cli.NewValueSourceChain(cli.EnvVar("AUTH_GOOGLE_CLIENT_SECRET_FILE"), jsonValSrc("auth.google.client_secret_file")),
			},
			&cli.StringFlag{
				Name:    "google-redirect-url",
				Usage:   "URL Google redirects back to after login, must be registered with Google and route to /oauth/authorize",
				Value:   "http://localhost:8080/oauth/authorize",
				Sources: cli.NewValueSourceChain(cli.EnvVar("AUTH_GOOGLE_REDIRECT_URL"), jsonValSrc("auth.google.redirect_url")),
			},
			&cli.StringFlag{
				Name:      "log-level",
				Usage:     "Log level (debug, info, warn, error)",
				Value:     "info",
				Validator: validation.Enum("debug", "info", "warn", "error"),
				Sources:   cli.NewValueSourceChain(cli.EnvVar("AUTH_LOG_LEVEL"), jsonValSrc("logging.level")),
			},
			&cli.StringFlag{
				Name:    "log-file",
				Usage:   "File to write logs to in addition to stderr",
				Sources: cli.NewValueSourceChain(cli.EnvVar("AUTH_LOG_FILE"), jsonValSrc("logging.file")),
			},
			&cli.StringFlag{
				Name:    "trace-file",
				Usage:   "File to write traces to",
				Sources: cli.NewValueSourceChain(cli.EnvVar("AUTH_TRACE_FILE"), jsonValSrc("tracing.file")),
			},
			&cli.StringFlag{
				Name:    "trace-grpc-endpoint",
				Usage:   "OpenTelemetry collector gRPC endpoint (host:port) to send traces to",
				Sources: cli.NewValueSourceChain(cli.EnvVar("AUTH_TRACE_GRPC_ENDPOINT"), jsonValSrc("tracing.grpc_endpoint")),
			},
		},
		Before: func(ctx context.Context, cmd *cli.Command) (context.Context, error) {
			// Figure out the right config options
			if cmd.IsSet("config") {
				if _, err := os.Stat(configFilePath); err != nil {
					return ctx, fmt.Errorf("config file '%s' not found: %w", configFilePath, err)
				}
			} else if configFilePath == "" {
				defaultPath := "server/nopush/config.json"
				if _, err := os.Stat(defaultPath); err == nil {
					configFilePath = defaultPath
				}
			}

			// Set up logging based configuration
			logFile, err := openOptionalOutputFile(cmd, "log-file")
			if err != nil {
				return ctx, err
			}
			if logFile != nil {
				configureLogging(io.MultiWriter(os.Stderr, logFile))
			}
			if err := setLogLevel(cmd.String("log-level")); err != nil {
				return ctx, err
			}
			slog.DebugContext(ctx, "Debug logging enabled", "log_file", cmd.String("log-file"), "log_level", cmd.String("log-level"))

			// Set up tracing based on configuration
			traceFile, err := openOptionalOutputFile(cmd, "trace-file")
			if err != nil {
				return ctx, err
			}
			grpcEndpoint := cmd.String("trace-grpc-endpoint")
			shutdownTracing, err = setupTracing(ctx, traceFile, grpcEndpoint)
			if err != nil {
				if traceFile != nil {
					traceFile.Close()
				}
				return ctx, err
			}
			if shutdownTracing != nil {
				slog.InfoContext(ctx, "Tracing enabled", "trace_file", cmd.String("trace-file"), "trace_grpc_endpoint", grpcEndpoint)
			}
			return ctx, nil
		},
		// After is deferred before Before runs, so it runs even if Before or Action fail
		After: func(ctx context.Context, cmd *cli.Command) error {
			if shutdownTracing != nil {
				return shutdownTracing(ctx)
			}
			return nil
		},
	}
	return app
}

// openOptionalOutputFile opens the file named by the given flag, returning nil if the flag was not provided
func openOptionalOutputFile(cmd *cli.Command, flagName string) (*os.File, error) {
	path := cmd.String(flagName)
	if path == "" {
		return nil, nil
	}
	f, err := openOutputFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open %s: %w", flagName, err)
	}
	return f, nil
}

// runServer returns errors rather than exiting so the After cleanup (e.g. flushing traces) still runs
func runServer(ctx context.Context, cmd *cli.Command) error {
	cfg, err := loadConfigFromCLI(cmd)
	if err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	server, err := newServer(ctx, cfg)
	if err != nil {
		return fmt.Errorf("AuthServer failed to initialize: %w", err)
	}
	if err := server.Run(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("AuthServer fatal error: %w", err)
	}
	return nil
}
