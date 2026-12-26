package config

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/env/v2"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/providers/structs"
	"github.com/knadh/koanf/v2"
)

// EnvPrefix is the prefix of all TriageX environment variables.
const EnvPrefix = "TRIAGEX_"

// LoadOptions controls where configuration is loaded from.
type LoadOptions struct {
	// File is an optional path to a YAML configuration file.
	File string
	// Environ overrides the environment (for tests). Defaults to os.Environ.
	Environ func() []string
}

// Load builds the configuration from defaults, an optional file and the environment,
// resolves secret files and validates the result.
func Load(opts LoadOptions) (Config, error) {
	k := koanf.New(".")

	if err := k.Load(structs.Provider(Default(), "koanf"), nil); err != nil {
		return Config{}, fmt.Errorf("loading defaults: %w", err)
	}

	if opts.File != "" {
		if err := k.Load(file.Provider(opts.File), yaml.Parser()); err != nil {
			return Config{}, fmt.Errorf("loading config file %q: %w", opts.File, err)
		}
		// YAML reads an unquoted true or false as a boolean, and decoding would turn it
		// into "1" or "0".
		if b, ok := k.Get("database.tls").(bool); ok {
			if err := k.Set("database.tls", strconv.FormatBool(b)); err != nil {
				return Config{}, fmt.Errorf("loading config file %q: database.tls: %w", opts.File, err)
			}
		}
	}

	envProvider := env.Provider(".", env.Opt{
		Prefix:        EnvPrefix,
		EnvironFunc:   opts.Environ,
		TransformFunc: envKey,
	})
	if err := k.Load(envProvider, nil); err != nil {
		return Config{}, fmt.Errorf("loading environment: %w", err)
	}

	var cfg Config
	if err := k.UnmarshalWithConf("", &cfg, koanf.UnmarshalConf{Tag: "koanf"}); err != nil {
		return Config{}, fmt.Errorf("decoding configuration: %w", err)
	}

	if err := cfg.resolveSecrets(); err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, fmt.Errorf("invalid configuration:\n%w", err)
	}

	return cfg, nil
}

// listKeys are settings that hold lists; their environment variables are
// comma-separated (TRIAGEX_SERVER__TRUSTED_PROXIES="10.0.0.0/8,192.0.2.1").
var listKeys = map[string]bool{
	"server.trusted_proxies": true, "auth.oidc.scopes": true, "integrations.allowed_networks": true,
}

// envKey maps TRIAGEX_DATABASE__MAX_OPEN_CONNS to database.max_open_conns.
// TRIAGEX_CONFIG is reserved for the config file path and is not a config key.
func envKey(k, v string) (string, any) {
	key := strings.TrimPrefix(k, EnvPrefix)
	if key == "CONFIG" {
		return "", nil
	}
	key = strings.ReplaceAll(strings.ToLower(key), "__", ".")
	if listKeys[key] {
		items := []string{}
		for item := range strings.SplitSeq(v, ",") {
			if item = strings.TrimSpace(item); item != "" {
				items = append(items, item)
			}
		}
		return key, items
	}
	return key, v
}
