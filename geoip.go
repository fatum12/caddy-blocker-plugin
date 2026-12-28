package caddyblocker

import (
	"net/netip"

	"github.com/oschwald/geoip2-golang/v2"
)

var (
	_ countryReader = (*geoip2.Reader)(nil)
	_ asnReader     = (*geoip2.Reader)(nil)
)

// countryReader can look up country and continent information for an IP.
// *geoip2.Reader satisfies this interface.
type countryReader interface {
	Country(ip netip.Addr) (*geoip2.Country, error)
	Close() error
}

// asnReader can look up ASN information for an IP.
// *geoip2.Reader satisfies this interface.
type asnReader interface {
	ASN(ip netip.Addr) (*geoip2.ASN, error)
	Close() error
}
