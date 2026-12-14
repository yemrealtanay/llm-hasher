package hasher

import (
	"net/http"
	"time"

	"github.com/yemrealtanay/llm-hasher/internal/detector"
)

// Option configures a Hasher.
type Option func(*options)

type options struct {
	ollamaBaseURL       string
	serviceURL          string
	serviceName         string
	distilBERTAPIToken  string
	glinerAPIToken      string
	ollamaModel         string
	ollamaTimeout       time.Duration
	confidenceThreshold float64
	chunkSize           int
	numParallel         int
	enabledTypes        []detector.PIIType
	vaultDBPath         string
	vaultKeyFile        string
	defaultTTL          time.Duration
	httpClient          *http.Client
}

func defaultOptions() options {
	return options{
		serviceURL:          "http://localhost:8090",
		ollamaBaseURL:       "http://localhost:11434",
		ollamaModel:         "llama3.2:3b",
		ollamaTimeout:       20 * time.Second,
		confidenceThreshold: 0.7,
		chunkSize:           800,
		numParallel:         4,
		vaultDBPath:         "data/vault.db",
		defaultTTL:          24 * time.Hour,
	}
}

// WithOllama selects Ollama and sets its base URL and model.
func WithOllama(baseURL, model string) Option {
	return func(o *options) {
		o.serviceURL = ""
		o.serviceName = "ollama"
		o.ollamaBaseURL = baseURL
		o.ollamaModel = model
	}
}

// WithDistilBERT selects the private DistilBERT service for contextual PII detection.
// The service runs separately from Go and defaults to http://localhost:8090.
func WithDistilBERT(baseURL string) Option {
	return func(o *options) {
		o.serviceName = "distilbert"
		o.serviceURL = baseURL
	}
}

// WithDistilBERTAPIToken sets the optional bearer token for DistilBERT requests.
func WithDistilBERTAPIToken(token string) Option {
	return func(o *options) { o.distilBERTAPIToken = token }
}

// WithGLiNER selects a private GLiNER service for contextual PII detection.
func WithGLiNER(baseURL string) Option {
	return func(o *options) {
		o.serviceName = "gliner"
		o.serviceURL = baseURL
	}
}

// WithGLiNERAPIToken sets the optional bearer token for GLiNER detection requests.
func WithGLiNERAPIToken(token string) Option {
	return func(o *options) { o.glinerAPIToken = token }
}

// WithOllamaTimeout sets the per-request contextual detector timeout.
func WithOllamaTimeout(d time.Duration) Option {
	return func(o *options) { o.ollamaTimeout = d }
}

// WithConfidenceThreshold sets the minimum confidence for contextual PII.
func WithConfidenceThreshold(t float64) Option {
	return func(o *options) { o.confidenceThreshold = t }
}

// WithChunking configures text chunking for large inputs.
func WithChunking(chunkSize, numParallel int) Option {
	return func(o *options) {
		o.chunkSize = chunkSize
		o.numParallel = numParallel
	}
}

// WithEnabledTypes restricts which PII types are detected.
func WithEnabledTypes(types ...detector.PIIType) Option {
	return func(o *options) { o.enabledTypes = types }
}

// WithVault configures the vault database path and key file.
func WithVault(dbPath, keyFile string) Option {
	return func(o *options) {
		o.vaultDBPath = dbPath
		o.vaultKeyFile = keyFile
	}
}

// WithDefaultTTL sets the default token TTL (0 = no expiry).
func WithDefaultTTL(d time.Duration) Option {
	return func(o *options) { o.defaultTTL = d }
}

// WithHTTPClient sets a custom HTTP client for contextual detector requests.
func WithHTTPClient(c *http.Client) Option {
	return func(o *options) { o.httpClient = c }
}
