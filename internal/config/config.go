package config

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	DetectorDistilBERT = "distilbert"
	DetectorGLiNER     = "gliner"
	DetectorOllama     = "ollama"
)

// Config is the top-level application configuration.
type Config struct {
	Detector         string        `yaml:"detector"`
	Server           ServerConfig  `yaml:"server"`
	Ollama           OllamaConfig  `yaml:"ollama"`
	DistilBERTURL    string        `yaml:"distilbert_url"`
	GLiNERURL        string        `yaml:"gliner_url"`
	DetectorAPIToken string        `yaml:"-"`
	Vault            VaultConfig   `yaml:"vault"`
	General          GeneralConfig `yaml:"general"`
}

type ServerConfig struct {
	APIToken     string        `yaml:"-"`
	Host         string        `yaml:"host"`
	Port         int           `yaml:"port"`
	ReadTimeout  time.Duration `yaml:"read_timeout"`
	WriteTimeout time.Duration `yaml:"write_timeout"`
}

type OllamaConfig struct {
	BaseURL             string        `yaml:"base_url"`
	Model               string        `yaml:"model"`
	Timeout             time.Duration `yaml:"timeout"`
	ConfidenceThreshold float64       `yaml:"confidence_threshold"`
	// ChunkSize is the max word count per chunk before parallel processing kicks in.
	ChunkSize    int      `yaml:"chunk_size"`
	NumParallel  int      `yaml:"num_parallel"`
	EnabledTypes []string `yaml:"enabled_types"`
}

type VaultConfig struct {
	DBPath          string        `yaml:"db_path"`
	KeyFile         string        `yaml:"key_file"`
	DefaultTTL      time.Duration `yaml:"default_ttl"`
	MaxTTL          time.Duration `yaml:"max_ttl"`
	CleanupInterval time.Duration `yaml:"cleanup_interval"`
}

type GeneralConfig struct {
	LogLevel string `yaml:"log_level"`
}

// Load reads the YAML config from path, expanding ${VAR} env-var references.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file: %w", err)
	}

	expanded := expandEnvVars(string(raw))

	var document yaml.Node
	if err := yaml.Unmarshal([]byte(expanded), &document); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	cfg := defaults()
	if document.Kind != 0 {
		if err := document.Decode(cfg); err != nil {
			return nil, fmt.Errorf("parse config: %w", err)
		}
	}
	if cfg.Detector == "" {
		cfg.Detector = DetectorDistilBERT
		if cfg.DistilBERTURL == "" && cfg.GLiNERURL != "" {
			cfg.Detector = DetectorGLiNER
		} else if document.Kind != 0 && cfg.DistilBERTURL == "" {
			var legacy struct {
				Ollama *yaml.Node `yaml:"ollama"`
			}
			if err := document.Decode(&legacy); err != nil {
				return nil, fmt.Errorf("parse detector config: %w", err)
			}
			if legacy.Ollama != nil {
				cfg.Detector = DetectorOllama
			}
		}
	}
	if cfg.GLiNERURL == "" {
		cfg.GLiNERURL = "http://localhost:8090"
	}
	switch cfg.Detector {
	case DetectorGLiNER:
		cfg.DetectorAPIToken = os.Getenv("GLINER_API_TOKEN")
	case DetectorDistilBERT:
		cfg.DetectorAPIToken = os.Getenv("DISTILBERT_API_TOKEN")
		if cfg.DistilBERTURL == "" {
			cfg.DistilBERTURL = "http://localhost:8090"
			if cfg.DetectorAPIToken == "" {
				cfg.DistilBERTURL = cfg.GLiNERURL
			}
		}
		// Legacy deployments used GLINER_* for the same private HTTP service.
		// Never attach that credential to an unrelated DistilBERT endpoint.
		if cfg.DetectorAPIToken == "" && strings.TrimRight(cfg.DistilBERTURL, "/") == strings.TrimRight(cfg.GLiNERURL, "/") {
			cfg.DetectorAPIToken = os.Getenv("GLINER_API_TOKEN")
		}
	}
	cfg.Server.APIToken = os.Getenv("LLM_HASHER_API_TOKEN")
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	return cfg, nil
}

// defaults returns a Config pre-filled with sensible defaults.
func defaults() *Config {
	return &Config{
		Server: ServerConfig{
			Host:         "0.0.0.0",
			Port:         8080,
			ReadTimeout:  30 * time.Second,
			WriteTimeout: 60 * time.Second,
		},
		Ollama: OllamaConfig{
			BaseURL:             "http://localhost:11434",
			Model:               "llama3.2:3b",
			Timeout:             20 * time.Second,
			ConfidenceThreshold: 0.7,
			ChunkSize:           800,
			NumParallel:         4,
		},
		Vault: VaultConfig{
			DBPath:          "data/vault.db",
			DefaultTTL:      24 * time.Hour,
			CleanupInterval: 1 * time.Hour,
		},
		General: GeneralConfig{
			LogLevel: "info",
		},
	}
}

// envVarRe matches ${VAR} and ${VAR:-default}
var envVarRe = regexp.MustCompile(`\$\{([^}]+)\}`)

func expandEnvVars(s string) string {
	return envVarRe.ReplaceAllStringFunc(s, func(match string) string {
		inner := strings.TrimSuffix(strings.TrimPrefix(match, "${"), "}")
		key, fallback, hasFallback := strings.Cut(inner, ":-")
		if val, ok := os.LookupEnv(key); ok {
			return val
		}
		if hasFallback {
			return fallback
		}
		return match
	})
}

func (c *Config) validate() error {
	if c.Server.Port <= 0 || c.Server.Port > 65535 {
		return fmt.Errorf("server.port must be 1–65535")
	}
	switch c.Detector {
	case DetectorDistilBERT, DetectorGLiNER:
	case DetectorOllama:
		if c.Ollama.BaseURL == "" {
			return fmt.Errorf("ollama.base_url is required")
		}
	default:
		return fmt.Errorf("detector must be distilbert, gliner or ollama")
	}
	if c.Ollama.ConfidenceThreshold < 0 || c.Ollama.ConfidenceThreshold > 1 {
		return fmt.Errorf("ollama.confidence_threshold must be 0.0–1.0")
	}
	if c.Vault.DefaultTTL < 0 || c.Vault.MaxTTL < 0 || c.Vault.CleanupInterval < 0 {
		return fmt.Errorf("vault durations must be nonnegative")
	}
	if c.Vault.MaxTTL > 0 && (c.Vault.DefaultTTL <= 0 || c.Vault.DefaultTTL > c.Vault.MaxTTL) {
		return fmt.Errorf("vault.default_ttl must be positive and within vault.max_ttl when a maximum is set")
	}
	return nil
}
