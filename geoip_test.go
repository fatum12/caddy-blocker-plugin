package caddyblocker

import (
	"github.com/oschwald/geoip2-golang/v2"
	"net/netip"
)

var (
	_ countryReader = (*mockCountryReader)(nil)
	_ asnReader     = (*mockASNReader)(nil)
)

// mockCountryReader is a test double for countryReader.
type mockCountryReader struct {
	isoCode       string
	continentCode string
	err           error
}

func (m *mockCountryReader) Country(ip netip.Addr) (*geoip2.Country, error) {
	if m.err != nil {
		return nil, m.err
	}
	r := &geoip2.Country{}
	r.Country.ISOCode = m.isoCode
	r.Continent.Code = m.continentCode
	return r, nil
}

func (m *mockCountryReader) Close() error {
	return nil
}

// mockASNReader is a test double for asnReader.
type mockASNReader struct {
	asn uint
	err error
}

func (m *mockASNReader) ASN(ip netip.Addr) (*geoip2.ASN, error) {
	if m.err != nil {
		return nil, m.err
	}
	r := &geoip2.ASN{}
	r.AutonomousSystemNumber = m.asn
	return r, nil
}

func (m *mockASNReader) Close() error {
	return nil
}
