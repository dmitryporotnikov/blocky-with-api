package server

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"

	"github.com/0xERR0R/blocky/api"
	"github.com/0xERR0R/blocky/config"
	"github.com/creasty/defaults"
	"github.com/go-chi/chi/v5"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("HTTP router", func() {
	var cfg config.Config

	BeforeEach(func() {
		Expect(defaults.Set(&cfg)).Should(Succeed())
	})

	get := func(path string) *httptest.ResponseRecorder {
		router := createHTTPRouter(&cfg, nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))

		return rec
	}

	rootBody := func() string {
		body, err := io.ReadAll(get("/").Result().Body)
		Expect(err).Should(Succeed())

		return string(body)
	}

	When("pprof is enabled (default)", func() {
		It("serves the pprof endpoints and links them on the root page", func() {
			Expect(cfg.Pprof.Enable).Should(BeTrue())
			Expect(get("/debug/pprof/cmdline").Code).Should(Equal(http.StatusOK))
			Expect(rootBody()).Should(ContainSubstring(`href="/debug/"`))
		})
	})

	When("pprof is disabled", func() {
		BeforeEach(func() {
			cfg.Pprof.Enable = false
		})

		It("does not serve the pprof endpoints nor link them on the root page", func() {
			Expect(get("/debug/pprof/cmdline").Code).Should(Equal(http.StatusNotFound))
			Expect(get("/debug/pprof/").Code).Should(Equal(http.StatusNotFound))
			Expect(rootBody()).ShouldNot(ContainSubstring(`/debug/`))
		})
	})
})

var _ = Describe("API key authentication", func() {
	var cfg config.Config

	BeforeEach(func() {
		Expect(defaults.Set(&cfg)).Should(Succeed())
	})

	router := func() *chi.Mux {
		return createHTTPRouter(&cfg, api.NewOpenAPIInterfaceImpl(nil, nil, nil, nil, nil, nil))
	}

	request := func(method, path string, headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		for name, value := range headers {
			req.Header.Set(name, value)
		}

		rec := httptest.NewRecorder()
		router().ServeHTTP(rec, req)

		return rec
	}

	When("no API key is configured", func() {
		It("does not require authentication", func() {
			Expect(cfg.API.IsEnabled()).Should(BeFalse())
			// the handler is reached (custom DNS is nil here, so it answers 500)
			Expect(request(http.MethodGet, "/api/dns/records", nil).Code).
				Should(Equal(http.StatusInternalServerError))
		})
	})

	When("an API key is configured", func() {
		BeforeEach(func() {
			cfg.API.APIKey = config.Secret("secret")
		})

		It("rejects requests without a key on /api paths", func() {
			rec := request(http.MethodGet, "/api/dns/records", nil)
			Expect(rec.Code).Should(Equal(http.StatusUnauthorized))
			Expect(rec.Body.String()).Should(ContainSubstring("Unauthorized"))
		})

		It("rejects a wrong key", func() {
			Expect(request(http.MethodGet, "/api/dns/records", map[string]string{
				"X-API-Key": "wrong",
			}).Code).Should(Equal(http.StatusUnauthorized))
		})

		It("accepts the key in the X-API-Key header", func() {
			Expect(request(http.MethodGet, "/api/dns/records", map[string]string{
				"X-API-Key": "secret",
			}).Code).Should(Equal(http.StatusInternalServerError))
		})

		It("accepts the key as an Authorization Bearer token", func() {
			Expect(request(http.MethodGet, "/api/dns/records", map[string]string{
				"Authorization": "Bearer secret",
			}).Code).Should(Equal(http.StatusInternalServerError))
		})

		It("does not require a key outside /api", func() {
			Expect(request(http.MethodGet, "/", nil).Code).Should(Equal(http.StatusOK))
		})
	})
})

var _ = Describe("CORS", func() {
	It("allows the X-API-Key request header", func() {
		handler := newCORSMiddleware()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodOptions, "/api/dns/records", nil)
		req.Header.Set("Origin", "https://example.com")
		req.Header.Set("Access-Control-Request-Method", http.MethodGet)
		req.Header.Set("Access-Control-Request-Headers", "X-API-Key")

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		Expect(rec.Code).Should(Equal(http.StatusNoContent))
		Expect(rec.Header().Get("Access-Control-Allow-Headers")).Should(ContainSubstring("X-API-Key"))
	})
})

var _ = Describe("getSmallestTTLFromAnswer", func() {
	answerWithTTLs := func(ttls ...uint32) *dns.Msg {
		msg := new(dns.Msg)

		for _, ttl := range ttls {
			rr, err := dns.NewRR(fmt.Sprintf("example.com. %d IN A 192.0.2.1", ttl))
			Expect(err).Should(Succeed())

			msg.Answer = append(msg.Answer, rr)
		}

		return msg
	}

	DescribeTable("returns the smallest TTL of the answer section",
		func(expected uint32, ttls ...uint32) {
			Expect(getSmallestTTLFromAnswer(answerWithTTLs(ttls...))).Should(Equal(expected))
		},
		Entry("no answer", uint32(0)),
		Entry("single record", uint32(123), uint32(123)),
		Entry("smallest record last", uint32(60), uint32(300), uint32(60)),
		Entry("smallest record first", uint32(60), uint32(60), uint32(300)),
		Entry("zero TTL last", uint32(0), uint32(60), uint32(0)),
		Entry("zero TTL first", uint32(0), uint32(0), uint32(60)),
	)
})
