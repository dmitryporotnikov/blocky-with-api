package resolver

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/0xERR0R/blocky/api"
	"github.com/0xERR0R/blocky/config"
	. "github.com/0xERR0R/blocky/helpertest"
	"github.com/0xERR0R/blocky/model"
	"github.com/miekg/dns"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/mock"
)

var _ = Describe("CustomDNSResolver dynamic records", func() {
	var (
		sut      *CustomDNSResolver
		next     *mockResolver
		cfg      config.CustomDNS
		path     string
		ctx      context.Context
		cancelFn context.CancelFunc
	)

	const ttl = 3600

	BeforeEach(func() {
		ctx, cancelFn = context.WithCancel(context.Background())
		DeferCleanup(cancelFn)

		path = filepath.Join(GinkgoT().TempDir(), "records.yaml")
		cfg = config.CustomDNS{
			CustomTTL:           config.Duration(time.Hour),
			FilterUnmappedTypes: true,
			DynamicFilePath:     path,
		}
	})

	JustBeforeEach(func() {
		sut = NewCustomDNSResolver(cfg)
		next = &mockResolver{}
		next.On("Resolve", mock.Anything).Return(&model.Response{Res: new(dns.Msg)}, nil)
		sut.Next(next)
	})

	reverse := func(ip string) string {
		name, err := dns.ReverseAddr(ip)
		Expect(err).Should(Succeed())

		return name
	}

	resolve := func(question string, qType dns.Type) *model.Response {
		resp, err := sut.Resolve(ctx, newRequest(question, qType))
		Expect(err).Should(Succeed())

		return resp
	}

	Describe("CRUD through the resolver", func() {
		It("answers the very next query, including reverse and subdomain lookups", func() {
			Expect(sut.AddDNSRecord("api.example", "A", "192.168.1.100", ttl)).Should(Succeed())

			Expect(resolve("api.example.", A)).Should(SatisfyAll(
				BeDNSRecord("api.example.", A, "192.168.1.100"),
				HaveTTL(BeNumerically("==", ttl)),
				HaveResponseType(model.ResponseTypeCUSTOMDNS),
			))

			// the mapping applies to subdomains, as for the static mapping
			Expect(resolve("www.api.example.", A)).
				Should(BeDNSRecord("www.api.example.", A, "192.168.1.100"))

			// reverse lookup sees the new record
			Expect(resolve(reverse("192.168.1.100"), PTR)).
				Should(BeDNSRecord(reverse("192.168.1.100"), PTR, "api.example."))

			Expect(sut.GetDNSRecords()).Should(ConsistOf(api.ApiDNSRecord{
				Domain: "api.example", Type: "A", Value: "192.168.1.100", Ttl: intPtr(ttl),
			}))
		})

		It("follows a CNAME added through the API", func() {
			Expect(sut.AddDNSRecord("target.example", "A", "10.0.0.9", ttl)).Should(Succeed())
			Expect(sut.AddDNSRecord("alias.example", "CNAME", "target.example", ttl)).Should(Succeed())

			Expect(resolve("alias.example.", A)).Should(SatisfyAll(
				BeDNSRecord("alias.example.", CNAME, "target.example."),
				BeDNSRecord("target.example.", A, "10.0.0.9"),
			))
		})

		It("replaces and deletes records, updating the reverse index too", func() {
			Expect(sut.AddDNSRecord("host.example", "A", "10.0.0.1", ttl)).Should(Succeed())

			newTTL := 60
			Expect(sut.UpdateDNSRecord("host.example", []api.ApiDNSRecord{
				{Type: "A", Value: "10.0.0.2", Ttl: &newTTL},
			})).Should(Succeed())

			Expect(resolve("host.example.", A)).Should(SatisfyAll(
				BeDNSRecord("host.example.", A, "10.0.0.2"),
				HaveTTL(BeNumerically("==", newTTL)),
			))
			Expect(resolve(reverse("10.0.0.2"), PTR)).
				Should(BeDNSRecord(reverse("10.0.0.2"), PTR, "host.example."))
			Expect(resolve(reverse("10.0.0.1"), PTR).Res.Answer).Should(BeEmpty())

			Expect(sut.DeleteDNSRecord("host.example")).Should(Succeed())
			Expect(resolve("host.example.", A).Res.Answer).Should(BeEmpty())
			Expect(sut.GetDNSRecords()).Should(BeEmpty())
		})

		It("removes only the records of the requested type", func() {
			Expect(sut.AddDNSRecord("multi.example", "A", "10.0.0.3", ttl)).Should(Succeed())
			Expect(sut.AddDNSRecord("multi.example", "TXT", "hello", ttl)).Should(Succeed())

			Expect(sut.RemoveDNSRecord("multi.example", "A")).Should(Succeed())

			Expect(resolve("multi.example.", A).Res.Answer).Should(BeEmpty())
			Expect(resolve("multi.example.", TXT)).
				Should(BeDNSRecord("multi.example.", TXT, "hello"))
		})
	})

	Describe("Persistence", func() {
		It("writes the records and loads them on the next start", func() {
			Expect(sut.AddDNSRecord("persisted.example", "AAAA", "2001:db8::1", ttl)).Should(Succeed())
			Expect(path).Should(BeARegularFile())

			reloaded := NewCustomDNSResolver(cfg)
			Expect(reloaded.mapping).Should(HaveKey("persisted.example"))
			Expect(reloaded.mapping["persisted.example"]).Should(HaveLen(1))
		})

		It("loads an old-format dynamic file", func() {
			oldFormat := fmt.Sprintf(`records:
  "old.example.":
    - type: A
      value: 192.0.2.10
      ttl: %d
    - type: TXT
      value: old
      ttl: %d
`, ttl, ttl)
			Expect(os.WriteFile(path, []byte(oldFormat), 0o600)).Should(Succeed())

			// rebuild from the file that was just written
			sut = NewCustomDNSResolver(cfg)
			sut.Next(next)

			Expect(resolve("old.example.", A)).
				Should(BeDNSRecord("old.example.", A, "192.0.2.10"))
			Expect(resolve("old.example.", TXT)).
				Should(BeDNSRecord("old.example.", TXT, "old"))
			Expect(resolve(reverse("192.0.2.10"), PTR)).
				Should(BeDNSRecord(reverse("192.0.2.10"), PTR, "old.example."))
		})

		It("is enabled when only the dynamic file is configured", func() {
			Expect(cfg.IsEnabled()).Should(BeTrue())
			Expect(sut.IsEnabled()).Should(BeTrue())
		})
	})

	Describe("Invalid input", func() {
		It("rejects invalid values, unknown types and empty domains", func() {
			Expect(sut.AddDNSRecord("bad.example", "A", "not-an-ip", ttl)).
				Should(MatchError(ContainSubstring("invalid A record value")))
			Expect(sut.AddDNSRecord("bad.example", "AAAA", "192.0.2.1", ttl)).
				Should(MatchError(ContainSubstring("invalid AAAA record value")))
			Expect(sut.AddDNSRecord("bad.example", "MX", "mail.example", ttl)).
				Should(MatchError(ContainSubstring("unsupported record type")))
			Expect(sut.AddDNSRecord("", "A", "192.0.2.1", ttl)).
				Should(MatchError(ContainSubstring("domain cannot be empty")))

			Expect(sut.GetDNSRecords()).Should(BeEmpty())
			Expect(resolve("bad.example.", A).Res.Answer).Should(BeEmpty())
		})

		It("reports unknown domains", func() {
			Expect(sut.DeleteDNSRecord("missing.example")).
				Should(MatchError(ContainSubstring("domain not found")))
			Expect(sut.RemoveDNSRecord("missing.example", "A")).
				Should(MatchError(ContainSubstring("domain not found")))
		})
	})

	Describe("Concurrent updates while resolving", func() {
		It("is race free", func() {
			Expect(sut.AddDNSRecord("race.example", "A", "10.0.0.10", ttl)).Should(Succeed())

			var wg sync.WaitGroup

			errs := make(chan error, 4)

			for range 4 {
				wg.Add(1)

				go func() {
					defer wg.Done()
					defer GinkgoRecover()

					for range 100 {
						resp, err := sut.Resolve(ctx, newRequest("race.example.", A))
						if err != nil {
							errs <- err

							return
						}

						if len(resp.Res.Answer) == 0 {
							errs <- fmt.Errorf("no answer")

							return
						}
					}
				}()
			}

			wg.Add(1)

			go func() {
				defer wg.Done()
				defer GinkgoRecover()

				for i := range 50 {
					ip := fmt.Sprintf("10.0.0.%d", i%250+1)
					if err := sut.AddDNSRecord("race.example", "A", ip, ttl); err != nil {
						errs <- err

						return
					}

					if err := sut.UpdateDNSRecord("race.example", []api.ApiDNSRecord{
						{Type: "A", Value: ip},
					}); err != nil {
						errs <- err

						return
					}
				}
			}()

			wg.Wait()
			close(errs)

			for err := range errs {
				Expect(err).ShouldNot(HaveOccurred())
			}
		})
	})
})

func intPtr(i int) *int { return &i }
