package config

import (
	"net"
	"os"
	"path/filepath"

	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("CustomDNS dynamic records", func() {
	suiteBeforeEach()

	var (
		cfg  CustomDNS
		path string
	)

	BeforeEach(func() {
		path = filepath.Join(GinkgoT().TempDir(), "records.yaml")
		cfg = CustomDNS{DynamicFilePath: path}
	})

	Describe("IsEnabled", func() {
		It("is true when only dynamicFile is set", func() {
			Expect(cfg.IsEnabled()).Should(BeTrue())
		})

		It("is false when nothing is set", func() {
			Expect((&CustomDNS{}).IsEnabled()).Should(BeFalse())
		})
	})

	Describe("RecordToRR", func() {
		It("builds the supported record types", func() {
			rr, err := cfg.RecordToRR("example.com", "a", "192.0.2.1", 60)
			Expect(err).Should(Succeed())
			Expect(rr).Should(BeAssignableToTypeOf(&dns.A{}))
			Expect(rr.Header().Name).Should(Equal("example.com."))
			Expect(rr.Header().Ttl).Should(Equal(uint32(60)))

			rr, err = cfg.RecordToRR("example.com", "AAAA", "2001:db8::1", 60)
			Expect(err).Should(Succeed())
			Expect(rr).Should(BeAssignableToTypeOf(&dns.AAAA{}))

			rr, err = cfg.RecordToRR("example.com", "TXT", "hello", 60)
			Expect(err).Should(Succeed())
			Expect(rr).Should(BeAssignableToTypeOf(&dns.TXT{}))

			rr, err = cfg.RecordToRR("example.com", "CNAME", "target.example", 60)
			Expect(err).Should(Succeed())
			Expect(rr).Should(BeAssignableToTypeOf(&dns.CNAME{}))

			rr, err = cfg.RecordToRR("example.com", "SRV", "1 2 443 target.example", 60)
			Expect(err).Should(Succeed())
			Expect(rr).Should(BeAssignableToTypeOf(&dns.SRV{}))

			rr, err = cfg.RecordToRR("example.com", "PTR", "target.example", 60)
			Expect(err).Should(Succeed())
			Expect(rr).Should(BeAssignableToTypeOf(&dns.PTR{}))
		})

		It("rejects invalid values and types", func() {
			_, err := cfg.RecordToRR("example.com", "A", "nope", 60)
			Expect(err).Should(MatchError(ContainSubstring("invalid A record value")))

			_, err = cfg.RecordToRR("example.com", "AAAA", "192.0.2.1", 60)
			Expect(err).Should(MatchError(ContainSubstring("invalid AAAA record value")))

			_, err = cfg.RecordToRR("example.com", "SRV", "nope", 60)
			Expect(err).Should(MatchError(ContainSubstring("invalid SRV record value")))

			_, err = cfg.RecordToRR("example.com", "MX", "mail.example", 60)
			Expect(err).Should(MatchError(ContainSubstring("unsupported record type")))
		})
	})

	Describe("Save and load", func() {
		It("round-trips records through the file", func() {
			a, err := cfg.RecordToRR("example.com", "A", "192.0.2.1", 60)
			Expect(err).Should(Succeed())

			mapping := CustomDNSMapping{"example.com": {a}}

			Expect(cfg.SaveDynamicRecords(mapping)).Should(Succeed())
			Expect(path).Should(BeARegularFile())

			loaded, err := cfg.LoadDynamicRecords()
			Expect(err).Should(Succeed())
			Expect(loaded).Should(HaveKey("example.com"))
			Expect(loaded["example.com"]).Should(HaveLen(1))

			got := loaded["example.com"][0]
			Expect(got).Should(BeAssignableToTypeOf(&dns.A{}))
			Expect(got.(*dns.A).A).Should(Equal(net.ParseIP("192.0.2.1")))
			Expect(got.Header().Ttl).Should(Equal(uint32(60)))
		})

		It("loads an old-format file", func() {
			data := `records:
  "old.example.":
    - type: A
      value: 192.0.2.10
      ttl: 30
    - type: TXT
      value: hello
      ttl: 30
`
			Expect(os.WriteFile(path, []byte(data), 0o600)).Should(Succeed())

			loaded, err := cfg.LoadDynamicRecords()
			Expect(err).Should(Succeed())
			Expect(loaded).Should(HaveKey("old.example."))
			Expect(loaded["old.example."]).Should(HaveLen(2))
		})

		It("treats a missing file as empty", func() {
			cfg.DynamicFilePath = filepath.Join(GinkgoT().TempDir(), "missing.yaml")

			loaded, err := cfg.LoadDynamicRecords()
			Expect(err).Should(Succeed())
			Expect(loaded).Should(BeEmpty())
		})

		It("does nothing when no file is configured", func() {
			empty := CustomDNS{}

			Expect(empty.SaveDynamicRecords(CustomDNSMapping{})).Should(Succeed())

			loaded, err := empty.LoadDynamicRecords()
			Expect(err).Should(Succeed())
			Expect(loaded).Should(BeNil())
		})
	})

	Describe("LogConfig", func() {
		It("logs the dynamic file path", func() {
			cfg.LogConfig(logger)

			Expect(hook.Messages).Should(ContainElement(ContainSubstring("dynamicFile = " + path)))
		})
	})
})

var _ = Describe("API config", func() {
	suiteBeforeEach()

	Describe("IsEnabled", func() {
		It("is false by default", func() {
			Expect((&API{}).IsEnabled()).Should(BeFalse())
		})

		It("is true when a key is set", func() {
			Expect((&API{APIKey: "secret"}).IsEnabled()).Should(BeTrue())
		})
	})

	Describe("LogConfig", func() {
		It("never logs the key", func() {
			api := API{APIKey: "super-secret-key"}

			api.LogConfig(logger)

			Expect(hook.Messages).ShouldNot(BeEmpty())

			for _, message := range hook.Messages {
				Expect(message).ShouldNot(ContainSubstring("super-secret-key"))
			}

			Expect(hook.Messages).Should(ContainElement(ContainSubstring(secretObfuscator)))
		})
	})
})
