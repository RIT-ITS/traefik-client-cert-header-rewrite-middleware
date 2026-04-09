package traefik_client_cert_header_rewrite_middleware_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	traefik_client_cert_header_rewrite_middleware "github.com/RIT-ITS/traefik-client-cert-header-rewrite-middleware"
)

func TestParseCertInfoHeader(t *testing.T) {
	tests := map[string]map[string]string{
		`Subject="CN=traefik-mig.cat.clawsdev.rit.edu";Issuer="C=US, ST=New York, L=Rochester, O=Information and Technology Services, OU=CLAWS, CN=CLAWS BETA CA, emailAddress=claws@rit.edu"`: {
			"Subject": "CN=traefik-mig.cat.clawsdev.rit.edu",
			"Issuer":  "C=US, ST=New York, L=Rochester, O=Information and Technology Services, OU=CLAWS, CN=CLAWS BETA CA, emailAddress=claws@rit.edu",
		},
		"Subject=%22CN=traefik-mig.cat.clawsdev.rit.edu%22;Issuer=%22C=US,%20ST=New%20York,%20L=Rochester,%20O=Information%20and%20Technology%20Services,%20OU=CLAWS,%20CN=CLAWS%20BETA%20CA,%20emailAddress=claws@rit.edu%22": {
			"Subject": "CN=traefik-mig.cat.clawsdev.rit.edu",
			"Issuer":  "C=US, ST=New York, L=Rochester, O=Information and Technology Services, OU=CLAWS, CN=CLAWS BETA CA, emailAddress=claws@rit.edu",
		},
		"": {},
	}

	for input, expected := range tests {
		actual := traefik_client_cert_header_rewrite_middleware.ParseCertInfoHeader(input)
		if !reflect.DeepEqual(actual, expected) {
			t.Errorf("unexpected parse result for %q: expected %#v got %#v", input, expected, actual)
		}
	}
}

func TestRewrite(t *testing.T) {
	cfg := traefik_client_cert_header_rewrite_middleware.CreateConfig()
	cfg.Enabled = true

	ctx := context.Background()
	next := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {})

	tests := map[string]string{
		"Subject=%22CN=traefik-mig.cat.clawsdev.rit.edu%22;Issuer=%22C=US,%20ST=New%20York,%20L=Rochester,%20O=Information%20and%20Technology%20Services,%20OU=CLAWS,%20CN=CLAWS%20BETA%20CA,%20emailAddress=claws@rit.edu%22": "CN=traefik-mig.cat.clawsdev.rit.edu",
		"Subject=%22CN=traefik-mig.cat.clawsdev.rit.edu%22": "CN=traefik-mig.cat.clawsdev.rit.edu",
		"Issuer=%22C=US,%20ST=New%20York,%20L=Rochester,%20O=Information%20and%20Technology%20Services,%20OU=CLAWS,%20CN=CLAWS%20BETA%20CA,%20emailAddress=claws@rit.edu%22": "",
		"": "",
	}

	handler, err := traefik_client_cert_header_rewrite_middleware.New(ctx, next, cfg, "cert-header-middleware")
	if err != nil {
		t.Fatal(err)
	}

	for headerIn, headerOut := range tests {
		recorder := httptest.NewRecorder()

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost", nil)
		req.Header.Add("X-Forwarded-Tls-Client-Cert-Info", headerIn)

		if err != nil {
			t.Fatal(err)
		}

		handler.ServeHTTP(recorder, req)
		// Non canonical access is intentional
		headers, ok := req.Header["HTTP_SSL_CLIENT_SUBJECT_DN"]
		header := ""
		if ok {
			header = headers[0]
		}
		if header != headerOut {
			t.Errorf("invalid header value: expected '%s' got '%s'", headerOut, req.Header.Get("HTTP_SSL_CLIENT_SUBJECT_DN"))
		}
	}

	cfg.Enabled = false
	handler, err = traefik_client_cert_header_rewrite_middleware.New(ctx, next, cfg, "cert-header-middleware")
	for headerIn := range tests {
		recorder := httptest.NewRecorder()

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost", nil)
		req.Header.Add("X-Forwarded-Tls-Client-Cert-Info", headerIn)

		if err != nil {
			t.Fatal(err)
		}

		handler.ServeHTTP(recorder, req)
		if req.Header.Get("HTTP_SSL_CLIENT_SUBJECT_DN") != "" {
			t.Errorf("invalid header value: expected '%s' got '%s'", "", req.Header.Get("HTTP_SSL_CLIENT_SUBJECT_DN"))
		}
	}

}
