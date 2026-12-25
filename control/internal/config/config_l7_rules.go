package config

// L7RuleOverrideLimit caps operator rule overrides and enforce-rule entries in
// both the startup configuration and the administrable L7 settings namespace.
const L7RuleOverrideLimit = 128

// SupportedL7RuleOverrides is the closed allowlist of built-in L7 rules whose
// enablement, score, confidence and block eligibility may be administered.
// The detection patterns themselves are read-only: an operator can tune a
// signature, never invent one.
var SupportedL7RuleOverrides = map[string]struct{}{
	"L7.SQLI.UNION_SELECT": {}, "L7.SQLI.BOOLEAN_TAUTOLOGY": {}, "L7.SQLI.TIME_DELAY": {}, "L7.SQLI.STACKED_QUERY": {},
	"L7.SQLI.SCHEMA_PROBE": {}, "L7.SQLI.COMMENT_OBFUSCATION": {},
	"L7.XSS.SCRIPT_TAG": {}, "L7.XSS.EVENT_HANDLER": {}, "L7.XSS.ACTIVE_URI": {}, "L7.XSS.IFRAME_SRCDOC": {},
	"L7.CMD.SHELL_CHAIN": {}, "L7.CMD.SUBSTITUTION": {}, "L7.CMD.WINDOWS_CHAIN": {},
	"L7.PATH.TRAVERSAL": {}, "L7.FILE.STREAM_WRAPPER": {}, "L7.SSTI.TEMPLATE_EXPR": {},
	"L7.XXE.DECLARATION": {}, "L7.XXE.EXTERNAL_SYSTEM": {},
	"L7.DESERIALIZE.PHP": {}, "L7.DESERIALIZE.JAVA": {},
	"L7.SCANNER.PROBE": {}, "L7.SCANNER.RECON": {}, "L7.SCANNER.USER_AGENT": {},
	"L7.MALWARE.EICAR":     {},
	"L7.CRLF.HEADER_SPLIT": {}, "L7.CODE.PHP_TAG": {}, "L7.JNDI.LOOKUP": {},
	"L7.SSRF.DANGEROUS_SCHEME": {}, "L7.SSRF.INTERNAL_TARGET": {},
	"L7.HTTP.DUPLICATE_CONTENT_LENGTH": {}, "L7.HTTP.INVALID_CONTENT_LENGTH": {}, "L7.HTTP.CL_TE_AMBIGUITY": {},
	"L7.HTTP.INVALID_TRANSFER_ENCODING": {}, "L7.HTTP.TRACE_METHOD": {},
	"L7.UPLOAD.INVALID_MULTIPART": {}, "L7.UPLOAD.PART_BUDGET": {}, "L7.UPLOAD.SIZE_BUDGET": {}, "L7.UPLOAD": {},
	"L7.PHP.SESSION_UPLOAD_PROGRESS": {},
	"L7.RATE_LIMIT.CLIENT":           {}, "L7.RATE_LIMIT.SENSITIVE_ROUTE": {}, "L7.RATE_LIMIT.SENSITIVE_ROUTE_GLOBAL": {}, "L7.RATE_LIMIT": {},
	"L7.RESPONSE.SQL_ERROR": {}, "L7.RESPONSE.SOURCE_CODE": {}, "L7.RESPONSE.STACK_TRACE": {},
	"L7.RESPONSE.DIRECTORY_INDEX": {}, "L7.RESPONSE.PRIVATE_KEY": {}, "L7.RESPONSE.TECHNOLOGY_DISCLOSURE": {},
	"TLS.CLIENTHELLO.MALFORMED": {}, "TLS.CLIENT_IP.INVALID": {}, "TLS.JA3.MALICIOUS": {}, "TLS.JA3.STRUCTURAL_SPOOF": {},
	"TLS.JA3.UNKNOWN": {}, "TLS.SNI.MISSING": {}, "TLS.SNI.INVALID": {}, "TLS.SNI.FOREIGN": {},
	"TLS.SNI.REPEATED_INVALID": {}, "TLS.HANDSHAKE.FLOOD": {}, "TLS.HOST_MISMATCH": {},
}

// L7RuleFamilyPrefixes lists allowlisted identifiers that act as a family
// prefix over runtime-generated rule identifiers, for example
// "L7.RATE_LIMIT" covering "L7.RATE_LIMIT.CLIENT".
var L7RuleFamilyPrefixes = []string{"L7.RATE_LIMIT", "L7.UPLOAD"}

// L7RuleOverrideIDAllowed reports whether id is one of the administrable
// built-in L7 rules.
func L7RuleOverrideIDAllowed(id string) bool {
	_, ok := SupportedL7RuleOverrides[id]
	return ok
}

// IsL7RuleFamily reports whether id is an allowed rule-family prefix.
func IsL7RuleFamily(id string) bool {
	for _, family := range L7RuleFamilyPrefixes {
		if id == family {
			return true
		}
	}
	return false
}
