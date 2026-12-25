// STATUS: DIAMANT VGT SUPREME
//
// GF-004 (Welle 7): calibration for legitimate WordPress self-cron requests.
//
// WordPress spawns its own cron over HTTP with a User-Agent of the shape
// "WordPress/<version>; <site-url>". When the site URL is a loopback or
// private-network address, the generic L7 SSRF detector treats the site's own
// URL inside that User-Agent as an internal-target probe. The request is
// blocked, and after five enforced blocks in five minutes Kinetic escalates to
// L7.HTTP.REPEATED_BLOCK and bans the host's own address (GF-004).
//
// This calibration is deliberately narrow. It only applies to a POST whose
// normalized path is exactly /wp-cron.php, whose source is one of the host's
// own interface addresses (IPv4 or IPv6) or loopback, and whose single
// User-Agent header is a well-formed WordPress cron UA for the very host the
// request is addressed to. Only the SSRF finding that arises from that header
// is skipped. Every other candidate (query, body, Referer, other headers),
// every other detector and every attacker-supplied finding still applies.
package main

import (
	"net"
	"net/url"
	"strings"
)

const l7WPCronPath = "/wp-cron.php"

// l7WordPressSelfCronRequest reports whether req is the self-referential
// WordPress cron call whose User-Agent must not be treated as an SSRF payload.
func l7WordPressSelfCronRequest(req l7NormalizedRequest) bool {
	if req.Method != "POST" || req.Path != l7WPCronPath {
		return false
	}
	userAgents := req.Headers["user-agent"]
	if len(userAgents) != 1 || !l7WordPressCronUserAgentForHost(userAgents[0], req.Host) {
		return false
	}
	// Local source is the decisive second factor: the same WordPress UA from an
	// external client keeps its SSRF finding and stays blockable.
	self, _, err := selfIPGuardMatch(req.RemoteIP)
	return err == nil && self
}

// l7WordPressCronUserAgentForHost reports whether ua is a WordPress self-cron
// User-Agent ("WordPress/<version>; <site-url>") for the host of this request.
func l7WordPressCronUserAgentForHost(ua, requestHost string) bool {
	ua = strings.TrimSpace(ua)
	if ua == "" || len(ua) > 512 {
		return false
	}
	version, rest, found := strings.Cut(ua, ";")
	if !found || !strings.HasPrefix(version, "WordPress/") {
		return false
	}
	version = strings.TrimPrefix(version, "WordPress/")
	if version == "" || len(version) > 32 {
		return false
	}
	for _, character := range version {
		// WordPress versions are digits, dots and occasional release suffixes.
		// Anything else (quotes, slashes, comment markers, whitespace) is not a
		// version this calibration is willing to vouch for.
		if (character < '0' || character > '9') &&
			(character < 'a' || character > 'z') &&
			(character < 'A' || character > 'Z') &&
			character != '.' && character != '_' && character != '-' {
			return false
		}
	}
	site := strings.TrimSpace(rest)
	if site == "" || strings.ContainsAny(site, " \t\r\n") {
		return false
	}
	parsedSite, err := url.Parse(site)
	if err != nil || parsedSite.User != nil || parsedSite.Host == "" {
		return false
	}
	if parsedSite.RawQuery != "" || parsedSite.Fragment != "" {
		return false
	}
	if parsedSite.Scheme != "http" && parsedSite.Scheme != "https" {
		return false
	}
	parsedRequestHost, err := url.Parse("http://" + requestHost)
	if err != nil {
		return false
	}
	siteHost := strings.ToLower(strings.TrimSuffix(parsedSite.Hostname(), "."))
	requestHostname := strings.ToLower(strings.TrimSuffix(parsedRequestHost.Hostname(), "."))
	if siteHost == "" || requestHostname == "" {
		return false
	}
	return l7SameHost(siteHost, requestHostname)
}

func l7SameHost(a, b string) bool {
	if a == b {
		return true
	}
	ipA, ipB := net.ParseIP(a), net.ParseIP(b)
	return ipA != nil && ipB != nil && ipA.Equal(ipB)
}
