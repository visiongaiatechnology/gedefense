// STATUS: DIAMANT VGT SUPREME
package l7

import (
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
)

func ParseClientHello(payload []byte) (TLSClientHelloSummary, error) {
	summary := TLSClientHelloSummary{}
	malformed := func(msg string) (TLSClientHelloSummary, error) {
		summary.Malformed = true
		return summary, errors.New(msg)
	}
	if len(payload) < 43 || payload[0] != 22 || payload[5] != 1 {
		return malformed("not a TLS ClientHello record")
	}
	recordLen := int(binary.BigEndian.Uint16(payload[3:5]))
	recordEnd := 5 + recordLen
	if recordLen < 4 || recordEnd > len(payload) {
		return malformed("truncated TLS record")
	}
	handshakeLen := int(payload[6])<<16 | int(payload[7])<<8 | int(payload[8])
	handshakeEnd := 9 + handshakeLen
	if handshakeLen < 34 || handshakeEnd > recordEnd {
		return malformed("truncated TLS ClientHello")
	}

	clientVersion := binary.BigEndian.Uint16(payload[9:11])
	offset := 43
	if offset >= handshakeEnd {
		return malformed("truncated session id")
	}
	sessionIDLen := int(payload[offset])
	offset++
	if offset+sessionIDLen+2 > handshakeEnd {
		return malformed("truncated session id")
	}
	offset += sessionIDLen

	cipherLen := int(binary.BigEndian.Uint16(payload[offset : offset+2]))
	offset += 2
	cipherCount := cipherLen / 2
	if cipherLen == 0 || cipherLen%2 != 0 || cipherCount > maxTLSCipherSuites || offset+cipherLen > handshakeEnd {
		return malformed("invalid cipher suite list")
	}
	cipherStrs := make([]string, 0, cipherCount)
	for i := 0; i < cipherLen; i += 2 {
		v := binary.BigEndian.Uint16(payload[offset+i : offset+i+2])
		if isGREASE(v) {
			summary.HasGREASE = true
			continue
		}
		summary.CipherSuites = append(summary.CipherSuites, v)
		cipherStrs = append(cipherStrs, fmt.Sprintf("%d", v))
	}
	offset += cipherLen

	if offset >= handshakeEnd {
		return malformed("truncated compression list")
	}
	compLen := int(payload[offset])
	offset++
	if compLen == 0 || offset+compLen > handshakeEnd {
		return malformed("invalid compression list")
	}
	offset += compLen

	extStrs := make([]string, 0, 16)
	curveStrs := make([]string, 0, 16)
	pointStrs := make([]string, 0, 4)
	if offset < handshakeEnd {
		if offset+2 > handshakeEnd {
			return malformed("truncated extension length")
		}
		extLen := int(binary.BigEndian.Uint16(payload[offset : offset+2]))
		offset += 2
		end := offset + extLen
		if end != handshakeEnd {
			return malformed("extension block length does not match ClientHello")
		}
		seenExtensions := make(map[uint16]struct{}, 16)
		extensionCount := 0
		for offset < end {
			if offset+4 > end {
				return malformed("truncated extension header")
			}
			extType := binary.BigEndian.Uint16(payload[offset : offset+2])
			extDataLen := int(binary.BigEndian.Uint16(payload[offset+2 : offset+4]))
			offset += 4
			if offset+extDataLen > end {
				return malformed("truncated extension value")
			}
			extensionCount++
			if extensionCount > maxTLSExtensions {
				return malformed("too many TLS extensions")
			}
			extData := payload[offset : offset+extDataLen]
			offset += extDataLen
			if isGREASE(extType) {
				summary.HasGREASE = true
				continue
			}
			if _, duplicate := seenExtensions[extType]; duplicate {
				return malformed("duplicate TLS extension")
			}
			seenExtensions[extType] = struct{}{}
			summary.Extensions = append(summary.Extensions, extType)
			extStrs = append(extStrs, fmt.Sprintf("%d", extType))

			switch extType {
			case 0: // server_name
				if len(extData) < 5 {
					return malformed("invalid SNI extension")
				}
				listLen := int(binary.BigEndian.Uint16(extData[0:2]))
				if listLen+2 != len(extData) || listLen < 3 {
					return malformed("invalid SNI list")
				}
				pos := 2
				hostNameSeen := false
				for pos < len(extData) {
					if pos+3 > len(extData) {
						return malformed("truncated SNI entry")
					}
					nameType := extData[pos]
					nameLen := int(binary.BigEndian.Uint16(extData[pos+1 : pos+3]))
					pos += 3
					if nameLen == 0 || pos+nameLen > len(extData) {
						return malformed("truncated SNI hostname")
					}
					if nameType == 0 {
						if hostNameSeen {
							return malformed("duplicate SNI host_name")
						}
						host, directIP, err := config.ParseTLSWireHostname(extData[pos : pos+nameLen])
						if err != nil {
							return malformed("invalid SNI hostname: " + err.Error())
						}
						summary.SNI = host
						summary.DirectIPInSNI = directIP
						hostNameSeen = true
					}
					pos += nameLen
				}
			case 16: // ALPN
				if err := validateALPNExtension(extData); err != nil {
					return malformed("invalid ALPN extension: " + err.Error())
				}
				summary.HasALPN = true
			case 10: // supported_groups
				if len(extData) < 4 {
					return malformed("invalid supported groups extension")
				}
				groupsLen := int(binary.BigEndian.Uint16(extData[:2]))
				if groupsLen == 0 || groupsLen%2 != 0 || groupsLen+2 != len(extData) || groupsLen/2 > maxTLSGroups {
					return malformed("invalid supported groups list")
				}
				for pos := 2; pos < len(extData); pos += 2 {
					v := binary.BigEndian.Uint16(extData[pos : pos+2])
					if isGREASE(v) {
						summary.HasGREASE = true
						continue
					}
					summary.Curves = append(summary.Curves, v)
					curveStrs = append(curveStrs, fmt.Sprintf("%d", v))
				}
			case 11: // ec_point_formats
				if len(extData) < 2 {
					return malformed("invalid EC point formats")
				}
				pointCount := int(extData[0])
				if pointCount == 0 || pointCount+1 != len(extData) || pointCount > maxTLSPointFormats {
					return malformed("invalid EC point formats")
				}
				for pos := 1; pos < len(extData); pos++ {
					summary.PointFormats = append(summary.PointFormats, extData[pos])
					pointStrs = append(pointStrs, fmt.Sprintf("%d", extData[pos]))
				}
			}
		}
	}

	summary.RawJA3String = fmt.Sprintf("%d,%s,%s,%s,%s", clientVersion,
		strings.Join(cipherStrs, "-"), strings.Join(extStrs, "-"),
		strings.Join(curveStrs, "-"), strings.Join(pointStrs, "-"))
	sum := md5.Sum([]byte(summary.RawJA3String)) // JA3 is defined as MD5; this is a fingerprint, not evidence integrity.
	summary.JA3Hash = hex.EncodeToString(sum[:])
	return summary, nil
}

func validateALPNExtension(extData []byte) error {
	if len(extData) < 3 {
		return errors.New("protocol list is missing")
	}
	listLen := int(binary.BigEndian.Uint16(extData[:2]))
	if listLen == 0 || listLen+2 != len(extData) {
		return errors.New("protocol list length mismatch")
	}
	pos := 2
	protocols := 0
	for pos < len(extData) {
		nameLen := int(extData[pos])
		pos++
		if nameLen == 0 || pos+nameLen > len(extData) {
			return errors.New("invalid protocol name")
		}
		pos += nameLen
		protocols++
		if protocols > 64 {
			return errors.New("too many ALPN protocols")
		}
	}
	if protocols == 0 {
		return errors.New("empty protocol list")
	}
	return nil
}

// allowedTLSHostname reports whether host is inside the configured server scope.
// An empty scope is NOT a wildcard: it returns false, and the callers publish an
// explicit degraded policy state instead of silently accepting every SNI
// (FIND-022). Only a configured allowlist can authorise a hostname.
func allowedTLSHostname(allowed map[string]struct{}, host string) bool {
	if len(allowed) == 0 {
		return false
	}
	host = config.NormalizeTLSHostname(host)
	if _, ok := allowed[host]; ok {
		return true
	}
	for pattern := range allowed {
		if strings.HasPrefix(pattern, "*.") {
			suffix := strings.TrimPrefix(pattern, "*")
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				return true
			}
		}
	}
	return false
}

// tlsPolicyUnconfiguredState is the explicit, operator-visible condition for an
// enabled TLS inspector without a configured server scope. It replaces the
// former silent "everything is allowed" behaviour of allowedTLSHostname.
const tlsPolicyUnconfiguredState = "UNCONFIGURED_DEGRADED"

// tlsAllowedDomainsPolicyProblem names the degraded policy state (or "" when the
// policy is configured). It is published into state.L7Status.TLSLastError so the
// silent deactivation of the SNI/Host spoof checks becomes visible, and it is
// also attached to ClientHello findings.
func tlsAllowedDomainsPolicyProblem(cfg config.L7Config) string {
	if !cfg.TLSEnabled || len(cfg.TLSAllowedDomains) > 0 {
		return ""
	}
	return "TLS allowed-domain policy is " + tlsPolicyUnconfiguredState +
		": no server scope is configured, so SNI and Host correlation cannot decide whether a request is in scope (checks remain fail-closed, not silently bypassed)"
}

func (e *TLSSecurityEngine) ensureBehaviorLocked(clientIP string, now time.Time) *TLSBehaviorState {
	if state, ok := e.behavior[clientIP]; ok {
		state.LastSeen = now
		return state
	}
	if len(e.behaviorRing) < e.maxTrackedClients {
		e.behaviorRing = append(e.behaviorRing, clientIP)
	} else if e.maxTrackedClients > 0 {
		if e.behaviorNext >= len(e.behaviorRing) {
			e.behaviorNext = 0
		}
		victim := e.behaviorRing[e.behaviorNext]
		delete(e.behavior, victim)
		e.behaviorRing[e.behaviorNext] = clientIP
		e.behaviorNext = (e.behaviorNext + 1) % e.maxTrackedClients
	}
	state := &TLSBehaviorState{FirstSeen: now, LastSeen: now, LastReset: now, SNIWindowStart: now}
	e.behavior[clientIP] = state
	return state
}
