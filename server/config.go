package main

import (
	"fmt"
	"os"
	"strings"

	cli "github.com/urfave/cli/v3"
)

type Config struct {
	ConfigFile   string
	CA           string
	CAPrivKey    string
	PProfEnabled bool
	Auth         AuthConfig
}

// AuthConfig describes how users authenticate. Bypass cannot be combined with other methods.
// If none are configured, no login routes are registered.
type AuthConfig struct {
	Bypass bool
	Google *OAuthClientConfig
}

type OAuthClientConfig struct {
	ClientID     string
	ClientSecret string
	// RedirectURL is where the identity provider sends the user back to after login
	RedirectURL string
}

func loadConfigFromCLI(cmd *cli.Command) (*Config, error) {
	cfg := &Config{
		ConfigFile:   cmd.String("config"),
		CA:           cmd.String("ca"),
		CAPrivKey:    cmd.String("ca-priv-key"),
		PProfEnabled: cmd.Bool("enable-pprof"),
	}

	auth, err := loadAuthConfigFromCLI(cmd)
	if err != nil {
		return nil, err
	}
	cfg.Auth = *auth
	return cfg, nil
}

func loadAuthConfigFromCLI(cmd *cli.Command) (*AuthConfig, error) {
	auth := &AuthConfig{Bypass: cmd.Bool("bypass-auth")}

	google, err := loadOAuthClientConfig(cmd, "google")
	if err != nil {
		return nil, err
	}
	auth.Google = google

	if auth.Bypass && auth.Google != nil {
		return nil, fmt.Errorf("bypass-auth cannot be combined with google authentication")
	}
	return auth, nil
}

// loadOAuthClientConfig loads the <prefix>-client-id and <prefix>-client-secret flags (or their -file variants),
// and <prefix>-redirect-url. Returns nil if neither the client id nor secret are provided.
func loadOAuthClientConfig(cmd *cli.Command, prefix string) (*OAuthClientConfig, error) {
	clientID, err := valueOrFile(cmd, prefix+"-client-id", prefix+"-client-id-file")
	if err != nil {
		return nil, err
	}
	clientSecret, err := valueOrFile(cmd, prefix+"-client-secret", prefix+"-client-secret-file")
	if err != nil {
		return nil, err
	}
	if clientID == "" && clientSecret == "" {
		return nil, nil
	}
	if clientID == "" || clientSecret == "" {
		return nil, fmt.Errorf("%s-client-id and %s-client-secret must be provided together", prefix, prefix)
	}
	return &OAuthClientConfig{ClientID: clientID, ClientSecret: clientSecret, RedirectURL: cmd.String(prefix + "-redirect-url")}, nil
}

// valueOrFile returns the value of valueFlag, or if it is not set, the trimmed contents of the file named by fileFlag
func valueOrFile(cmd *cli.Command, valueFlag string, fileFlag string) (string, error) {
	if val := cmd.String(valueFlag); val != "" {
		return val, nil
	}
	path := cmd.String(fileFlag)
	if path == "" {
		return "", nil
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("failed to read %s '%s': %w", fileFlag, path, err)
	}
	return strings.TrimSpace(string(content)), nil
}
