package traefik_client_cert_header_rewrite_middleware

import (
	"context"
	"net/http"
	"net/url"
	"strings"
)

// Configuration for the plugin
type Config struct {
	Enabled         bool              `json:"enabled,omitempty"`
	SourceHeader    string            `json:"source_header"`
	Transformations map[string]string `json:"transformations"`
}

// CreateConfig creates defaults for Config
func CreateConfig() *Config {
	return &Config{
		Enabled:         false,
		SourceHeader:    "X-Forwarded-Tls-Client-Cert-Info",
		Transformations: map[string]string{"HTTP_SSL_CLIENT_SUBJECT_DN": "Subject"},
	}
}

type CertHeaderMiddleware struct {
	next http.Handler
	cfg  *Config
	name string
}

// New created a new plugin.
func New(ctx context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	return &CertHeaderMiddleware{
		cfg:  config,
		next: next,
		name: name,
	}, nil
}

func (m *CertHeaderMiddleware) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	if m.cfg.Enabled {
		pairs := ParseCertInfoHeader(req.Header.Get(m.cfg.SourceHeader))

		for header, certInfoKey := range m.cfg.Transformations {
			if certPart, ok := pairs[certInfoKey]; ok {
				req.Header[header] = []string{certPart}
			}
		}
	}

	m.next.ServeHTTP(rw, req)
}

// ParseCertInfoHeader converts a semicolon-delimited header like
// Subject="CN=example";Issuer="C=US, O=Example CA"
// into a map of key/value pairs.
func ParseCertInfoHeader(value string) map[string]string {
	result := make(map[string]string)
	if value == "" {
		return result
	}

	decodedValue, err := url.QueryUnescape(value)
	if err != nil {
		return result
	}

	for _, part := range strings.Split(decodedValue, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		key, rawValue, found := strings.Cut(part, "=")
		if !found {
			continue
		}

		key = strings.TrimSpace(key)
		rawValue = strings.TrimSpace(rawValue)
		if key == "" {
			continue
		}

		rawValue = strings.Trim(rawValue, `"`)
		result[key] = rawValue
	}

	return result
}
