package config

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/miekg/dns"
	"github.com/sirupsen/logrus"
	"gopkg.in/yaml.v2"
)

// CustomDNS custom DNS configuration
type CustomDNS struct {
	RewriterConfig `yaml:",inline"`

	// TTL for DNS records defined in the mapping section (does not apply to zone file records).
	CustomTTL Duration `default:"1h" yaml:"customTTL"`
	// Simple domain-to-IP mappings; multiple IPs per domain separated by commas.
	Mapping CustomDNSMapping `yaml:"mapping"`
	// Per-client domain-to-IP mappings, keyed by client name (wildcards allowed), IP or CIDR
	// (several separated by commas). Only the client's most specific entry applies; for each
	// name of the subdomain walk it is checked before mapping.
	ClientMapping CustomDNSClientMapping `yaml:"clientMapping"`
	// DNS zone file content for more complex record definitions (A, AAAA, CNAME, TXT, SRV, HTTPS, SVCB).
	Zone ZoneFileDNS `default:"" yaml:"zone"`
	// If true, queries for types not defined for a domain return empty; if false, they are forwarded upstream.
	FilterUnmappedTypes bool `default:"true" yaml:"filterUnmappedTypes"`
	// Path to a YAML file holding DNS records managed through the REST API. When set, the
	// records are loaded at startup and written back on every change. Setting only this
	// option enables custom DNS.
	DynamicFilePath string `yaml:"dynamicFile"`
}

// DynamicDNSRecord is one record of the dynamic DNS file.
type DynamicDNSRecord struct {
	Type  string `yaml:"type"`
	Value string `yaml:"value"`
	TTL   uint32 `yaml:"ttl"`
}

// DynamicDNSFile is the on-disk format of the dynamic DNS file.
type DynamicDNSFile struct {
	Records map[string][]DynamicDNSRecord `yaml:"records"`
}

type (
	CustomDNSMapping       map[string]CustomDNSEntries
	CustomDNSEntries       []dns.RR
	CustomDNSClientMapping map[string]CustomDNSMapping

	ZoneFileDNS struct {
		RRs        CustomDNSMapping
		configPath string
	}
)

func (z *ZoneFileDNS) UnmarshalYAML(unmarshal func(any) error) error {
	var input string
	if err := unmarshal(&input); err != nil {
		return fmt.Errorf("failed to unmarshal zone file DNS: %w", err)
	}

	result := make(CustomDNSMapping)

	zoneParser := dns.NewZoneParser(strings.NewReader(input), "", z.configPath)
	zoneParser.SetIncludeAllowed(true)

	for {
		zoneRR, ok := zoneParser.Next()

		if !ok {
			if zoneParser.Err() != nil {
				return fmt.Errorf("zone file parsing error: %w", zoneParser.Err())
			}

			// Done
			break
		}

		domain := zoneRR.Header().Name

		if _, ok := result[domain]; !ok {
			result[domain] = make(CustomDNSEntries, 0, 1)
		}

		result[domain] = append(result[domain], zoneRR)
	}

	z.RRs = result

	return nil
}

func (c *CustomDNSEntries) UnmarshalYAML(unmarshal func(any) error) error {
	var input string
	if err := unmarshal(&input); err != nil {
		return fmt.Errorf("failed to unmarshal custom DNS entries: %w", err)
	}

	parts := strings.Split(input, ",")
	result := make(CustomDNSEntries, len(parts))

	for i, part := range parts {
		rr, err := configToRR(strings.TrimSpace(part))
		if err != nil {
			return fmt.Errorf("invalid custom DNS entry '%s': %w", part, err)
		}

		result[i] = rr
	}

	*c = result

	return nil
}

// IsEnabled implements `config.Configurable`.
func (c *CustomDNS) IsEnabled() bool {
	return len(c.Mapping) != 0 || len(c.ClientMapping) != 0 || c.DynamicFilePath != ""
}

// LogConfig implements `config.Configurable`.
func (c *CustomDNS) LogConfig(logger *logrus.Entry) {
	logger.Debugf("TTL = %s", c.CustomTTL)
	logger.Debugf("filterUnmappedTypes = %t", c.FilterUnmappedTypes)

	if c.DynamicFilePath != "" {
		logger.Infof("dynamicFile = %s", c.DynamicFilePath)
	}

	logger.Info("mapping:")

	for key, val := range c.Mapping {
		logger.Infof("  %s = %s", key, val)
	}

	if len(c.ClientMapping) == 0 {
		return
	}

	logger.Info("clientMapping:")

	for _, client := range slices.Sorted(maps.Keys(c.ClientMapping)) {
		logger.Infof("  %s:", client)

		mapping := c.ClientMapping[client]
		for _, key := range slices.Sorted(maps.Keys(mapping)) {
			logger.Infof("    %s = %s", key, mapping[key])
		}
	}
}

// validate rejects clientMapping keys that cannot match a client, and a client
// identifier listed under more than one key: the client would have two entries of
// equal precedence.
func (c *CustomDNS) validate() error {
	owner := make(map[string]string)

	for _, key := range slices.Sorted(maps.Keys(c.ClientMapping)) {
		ids, err := ParseClientIdentifiers(key)
		if err != nil {
			return fmt.Errorf("customDNS.clientMapping '%s': %w", key, err)
		}

		for _, id := range ids {
			if other, found := owner[id]; found {
				return fmt.Errorf("customDNS.clientMapping: client '%s' is listed under both '%s' and '%s'", id, other, key)
			}

			owner[id] = key
		}
	}

	return nil
}

// ParseClientIdentifiers splits a comma-separated clientMapping key into
// normalized client identifiers: lower case, IPs and CIDRs in canonical form. It
// returns the identifiers it could parse and an error for the first one it
// could not: an IP or CIDR that does not parse, an invalid wildcard pattern, an
// empty identifier, or "default" (mapping already applies to every client).
func ParseClientIdentifiers(key string) ([]string, error) {
	var (
		ids      []string
		firstErr error
	)

	for part := range strings.SplitSeq(key, ",") {
		id, err := parseClientIdentifier(strings.ToLower(strings.TrimSpace(part)))
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}

			continue
		}

		ids = append(ids, id)
	}

	return ids, firstErr
}

// defaultClient is the identifier that stands for every other client in
// clientGroupsBlock.
const defaultClient = "default"

func parseClientIdentifier(id string) (string, error) {
	switch {
	case id == "":
		return "", errors.New("empty client identifier")
	case id == defaultClient:
		return "", errors.New("'default' is not a client: use customDNS.mapping for every client")
	case strings.Contains(id, "/"):
		_, ipNet, err := net.ParseCIDR(id)
		if err != nil {
			return "", fmt.Errorf("invalid CIDR '%s'", id)
		}

		return ipNet.String(), nil
	case strings.Contains(id, ":") || (strings.Contains(id, ".") && strings.Trim(id, "0123456789.") == ""):
		// a client name cannot contain ':'; digits with dots are taken for IPv4, but digits
		// alone stay a name, as a DoH client ID can be one (/dns-query/42)
		ip := net.ParseIP(id)
		if ip == nil {
			return "", fmt.Errorf("invalid IP address '%s'", id)
		}

		return ip.String(), nil
	}

	if _, err := filepath.Match(id, ""); err != nil {
		return "", fmt.Errorf("invalid client name pattern '%s': %w", id, err)
	}

	return id, nil
}

// SaveDynamicRecords writes records to the configured dynamic file. It does nothing
// when no dynamic file is configured.
func (c *CustomDNS) SaveDynamicRecords(records CustomDNSMapping) error {
	if c.DynamicFilePath == "" {
		return nil
	}

	dynFile := DynamicDNSFile{
		Records: make(map[string][]DynamicDNSRecord, len(records)),
	}

	for domain, entries := range records {
		for _, rr := range entries {
			rec := DynamicDNSRecord{
				TTL: rr.Header().Ttl,
			}

			switch v := rr.(type) {
			case *dns.A:
				rec.Type = "A"
				rec.Value = v.A.String()
			case *dns.AAAA:
				rec.Type = "AAAA"
				rec.Value = v.AAAA.String()
			case *dns.TXT:
				rec.Type = "TXT"
				rec.Value = strings.Join(v.Txt, "")
			case *dns.CNAME:
				rec.Type = "CNAME"
				rec.Value = v.Target
			case *dns.SRV:
				rec.Type = "SRV"
				rec.Value = fmt.Sprintf("%d %d %d %s", v.Priority, v.Weight, v.Port, v.Target)
			case *dns.PTR:
				rec.Type = "PTR"
				rec.Value = v.Ptr
			}

			if rec.Type != "" {
				dynFile.Records[domain] = append(dynFile.Records[domain], rec)
			}
		}
	}

	data, err := yaml.Marshal(dynFile)
	if err != nil {
		return fmt.Errorf("failed to marshal dynamic records: %w", err)
	}

	err = os.WriteFile(c.DynamicFilePath, data, 0o600)
	if err != nil {
		return fmt.Errorf("failed to write dynamic records file: %w", err)
	}

	return nil
}

// LoadDynamicRecords reads the records of the configured dynamic file. A missing file
// is not an error: it simply holds no records yet.
func (c *CustomDNS) LoadDynamicRecords() (map[string][]dns.RR, error) {
	if c.DynamicFilePath == "" {
		return nil, nil
	}

	data, err := os.ReadFile(c.DynamicFilePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}

		return nil, fmt.Errorf("failed to read dynamic records file: %w", err)
	}

	var dynFile DynamicDNSFile
	if err := yaml.Unmarshal(data, &dynFile); err != nil {
		return nil, fmt.Errorf("failed to unmarshal dynamic records: %w", err)
	}

	result := make(map[string][]dns.RR, len(dynFile.Records))

	for domain, records := range dynFile.Records {
		for _, rec := range records {
			rr, err := c.RecordToRR(domain, rec.Type, rec.Value, rec.TTL)
			if err != nil {
				continue // skip invalid records, as the patch did
			}

			result[domain] = append(result[domain], rr)
		}
	}

	return result, nil
}

// RecordToRR creates a dns.RR for the dynamic DNS API from the given parameters.
func (c *CustomDNS) RecordToRR(domain, recType, value string, ttl uint32) (dns.RR, error) {
	domain = dns.Fqdn(domain)

	var rr dns.RR

	switch strings.ToUpper(recType) {
	case "A":
		ip := net.ParseIP(value)
		if ip == nil || ip.To4() == nil {
			return nil, fmt.Errorf("invalid A record value: %s", value)
		}

		a := new(dns.A)
		a.Hdr = dns.RR_Header{Name: domain, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}
		a.A = ip
		rr = a

	case "AAAA":
		ip := net.ParseIP(value)
		if ip == nil || ip.To4() != nil {
			return nil, fmt.Errorf("invalid AAAA record value: %s", value)
		}

		aaaa := new(dns.AAAA)
		aaaa.Hdr = dns.RR_Header{Name: domain, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl}
		aaaa.AAAA = ip
		rr = aaaa

	case "TXT":
		txt := new(dns.TXT)
		txt.Hdr = dns.RR_Header{Name: domain, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: ttl}
		txt.Txt = []string{value}
		rr = txt

	case "CNAME":
		cname := new(dns.CNAME)
		cname.Hdr = dns.RR_Header{Name: domain, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: ttl}
		cname.Target = dns.Fqdn(value)
		rr = cname

	case "SRV":
		var priority, weight, port uint16

		var target string

		_, err := fmt.Sscanf(value, "%d %d %d %s", &priority, &weight, &port, &target)
		if err != nil {
			return nil, fmt.Errorf("invalid SRV record value: %s", value)
		}

		srv := new(dns.SRV)
		srv.Hdr = dns.RR_Header{Name: domain, Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: ttl}
		srv.Priority = priority
		srv.Weight = weight
		srv.Port = port
		srv.Target = dns.Fqdn(target)
		rr = srv

	case "PTR":
		ptr := new(dns.PTR)
		ptr.Hdr = dns.RR_Header{Name: domain, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: ttl}
		ptr.Ptr = dns.Fqdn(value)
		rr = ptr

	default:
		return nil, fmt.Errorf("unsupported record type: %s", recType)
	}

	return rr, nil
}

func configToRR(ipStr string) (dns.RR, error) {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return nil, fmt.Errorf("invalid IP address '%s'", ipStr)
	}

	if ip.To4() != nil {
		a := new(dns.A)
		a.A = ip

		return a, nil
	}

	aaaa := new(dns.AAAA)
	aaaa.AAAA = ip

	return aaaa, nil
}
