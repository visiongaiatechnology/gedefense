// STATUS: DIAMANT VGT SUPREME
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type l7Detector interface {
	Detect(context.Context, l7NormalizedRequest, *l7RuntimeSnapshot) ([]L7Finding, error)
}

type l7PatternRule struct {
	id         string
	category   string
	summary    string
	severity   string
	score      int
	confidence int
	re         *regexp.Regexp
}

type l7PatternDetector struct {
	rules     []l7PatternRule
	prefilter *l7PrefilterAutomaton
}

type l7PatternDefinition struct {
	id, category, summary, severity, pattern string
	score, confidence                        int
}

// l7PatternDefinitions is the closed, read-only built-in signature set. The
// operator can tune enablement, score, confidence and block eligibility of
// these rules through the Fabric rule registry; the patterns themselves are
// never administrable.
var l7PatternDefinitions = []l7PatternDefinition{
	{"L7.SQLI.UNION_SELECT", "sqli", "SQL UNION-based injection syntax detected", "high", `(?i)(?:\bunion\s+(?:all\s+)?select\b|\bselect\b.{0,160}\bfrom\b.{0,160}(?:--|#|/\*))`, 90, 92},
	{"L7.SQLI.BOOLEAN_TAUTOLOGY", "sqli", "SQL boolean-tautology injection syntax detected", "high", `(?i)(?:['\"]\s*(?:or|and)\s+(?:['\"]?\w+['\"]?\s*=\s*['\"]?\w+['\"]?|\d+\s*=\s*\d+)|\b(?:or|and)\s+1\s*=\s*1\b|\b\d+\s+(?:or|and)\s+\d+\s*=\s*\d+\b)`, 75, 82},
	{"L7.SQLI.TIME_DELAY", "sqli", "SQL time-delay primitive detected", "high", `(?i)\b(?:sleep\s*\(|benchmark\s*\(|pg_sleep\s*\(|waitfor\s+delay\b|(?:select|and|or)\s*\(?\s*(?:sleep|benchmark|pg_sleep)\s*\()`, 95, 94},
	{"L7.SQLI.STACKED_QUERY", "sqli", "Stacked SQL statement syntax detected", "high", `(?i);\s*(?:select|insert|update|delete|drop|alter|create|exec(?:ute)?)\b`, 95, 92},
	{"L7.SQLI.SUBQUERY_PROBE", "sqli", "Parenthesised SQL sub-select detected", "high", `(?i)\(\s*select\b(?:\s*\(|\s+[^()]{0,160}\bfrom\b)`, 95, 92},
	// M4.1: a block comment placed *inside* a token (1/**\/OR/**\/1=1) is a pure
	// token-splitting evasion; it raises the score of the SQLi it hides without
	// matching legitimate prose or source code on its own.
	{"L7.SQLI.COMMENT_OBFUSCATION", "sqli-evasion", "SQL comment/whitespace token-splitting evasion detected", "medium", `\w\s*/\*|\*/\s*\w`, 60, 80},
	// M4.1: schema/function probing is what a sub-select based injection uses
	// instead of a trailing comment, so it must score on its own.
	{"L7.SQLI.SCHEMA_PROBE", "sqli", "SQL schema or file-access function probe detected", "high", `(?i)\b(?:information_schema\s*\.\s*(?:tables|columns|schemata|routines)|group_concat\s*\(|pg_catalog\s*\.|extractvalue\s*\(|updatexml\s*\(|load_file\s*\(|into\s+(?:out|dump)file\b|union\s+select\s+null\b)`, 90, 90},
	{"L7.SQLI.MSSQL_GADGET", "sqli", "MSSQL/Oracle/JSON SQL gadget detected", "high", `(?i)(?:\bdeclare\s+@\w+|\bwaitfor\s+delay\b|\bconvert\s*\(\s*(?:var)?binary\b|\b(?:master|msdb)\s*\.\s*(?:dbo\s*\.)?|\bxp_cmdshell\b|\bsp_\w+|\bsys\.fn_\w+|\bjson_(?:extract|depth|value|query|keys|array|search)\s*\()`, 95, 92},
	{"L7.ENCODING.OVERLONG_UTF8", "encoding", "Overlong UTF-8 path/scheme evasion detected", "high", `(?i)(?:%c0%ae|%c0%af|%c1%9c|\xc0\xae|\xc0\xaf|\xc1\x9c)`, 95, 96},
	{"L7.XSS.SCRIPT_TAG", "xss", "Executable script element detected", "high", `(?i)<\s*script\b`, 95, 97},
	{"L7.XSS.EVENT_HANDLER", "xss", "Inline browser event handler in tag/attribute context detected", "high", `(?i)(?:<\s*[a-z][^>]{0,512}\bon[a-z]{3,24}\s*=|\b(?:href|src|action|formaction|data|content|xlink:href)\s*=\s*["']?\s*on[a-z]{3,24}\s*=|(?:^|[\s;"'])["']?\s*on[a-z]{3,24}\s*=\s*(?:["']?\s*(?:alert|confirm|prompt|eval|fetch|document\.|window\.|location|Function\s*\(|\(|javascript:|ead\(|setInterval|setTimeout)))`, 95, 94},
	{"L7.XSS.ACTIVE_URI", "xss", "Active browser URI scheme in tag/attribute/call context detected", "high", `(?i)(?:(?:href|src|action|formaction|data|content|xlink:href)\s*=\s*["']?\s*(?:javascript|vbscript)\s*:|url\s*\(\s*["']?\s*(?:javascript|vbscript)\s*:|<\s*[a-z][^>]{0,512}\b(?:javascript|vbscript)\s*:|(?:javascript|vbscript)\s*:\s*(?:alert|confirm|prompt|eval|fetch|document\.|window\.|location\s*=|Function\s*\(|setInterval|setTimeout|\(|["'][^"']{0,64}["']\s*\)))`, 95, 95},
	{"L7.XSS.PROTO_POLLUTION", "xss", "Prototype-pollution key or constructor gadget detected", "high", `(?i)(?:__proto__\s*[\[.]|constructor\s*\(\s*["']|constructor\s*\.\s*prototype|(?:^|[?&{,])\s*__proto__\s*[:=])`, 95, 92},
	{"L7.XSS.JS_GADGET", "xss", "Executable JavaScript XSS gadget call detected", "high", `(?i)(?:\b(?:alert|confirm|prompt)\s*(?:\.\s*(?:call|apply)\s*\(|\(\s*(?:document\.(?:cookie|domain)|window\.|1|["']))|\(\s*(?:alert|confirm|prompt)\s*\)\s*\()`, 95, 92},
	{"L7.XSS.DOM_ACCESS", "xss", "DOM cookie/domain access gadget detected", "high", `(?i)\bdocument\s*\[\s*["'](?:cookie|domain|location|referrer)["']\s*\]`, 90, 92},
	{"L7.XSS.IFRAME_SRCDOC", "xss", "Executable iframe srcdoc payload detected", "high", `(?is)<\s*iframe\b[^>]{0,512}\bsrcdoc\s*=`, 95, 95},
	// M4.3: the benign-word utilities are the observable payload of a
	// semicolon-chained OS command (`?cmd=;cat /etc/passwd#`). The lookahead
	// requires an argument-shaped continuation (path, option, quote, variable), so
	// English prose such as "cats; cat food" does not match.
	{"L7.CMD.SHELL_CHAIN", "command-injection", "Shell command chaining syntax detected", "high", `(?i)(?:;|&&|\|\||\|)\s*(?:(?:/bin/)?(?:ba|da|z|k)?sh\b|(?:curl|wget|nc|ncat|socat|python\d*|perl|php|ruby)\b|(?:/usr)?(?:/bin/)?(?:cat|id|whoami|uname|hostname|ls|ifconfig|ip|ps|env|base64|sed|awk|grep|find|chmod|chown|rm|mv|cp|echo|printf|tee|tr|nslookup|dig|ping)\b\s+(?:[/'"$\\-]|\.\.?/|\$\())`, 95, 92},
	{"L7.CMD.SUBSTITUTION", "command-injection", "Shell command substitution syntax detected", "high", `(?i)(?:\$\([^\r\n]{1,512}\)|` + "`" + `[^\r\n]{1,512}` + "`" + `)`, 90, 90},
	{"L7.CMD.SHELLSHOCK", "command-injection", "Shellshock-style environment function detected", "high", `(?i)\(\s*\)\s*\{\s*:\s*;\s*\}\s*;`, 95, 97},
	{"L7.CMD.SHELL_IFS", "command-injection", "Shell IFS/operator token evasion detected", "high", `(?i)(?:\$\{?IFS\}?(?:\$9)?|\|\s*set\s+/a\b|(?:;|&&|\|\||\|)\s*(?:getent|wget|curl)\s+\S)`, 95, 94},
	{"L7.CMD.OPTION_INJECTION", "command-injection", "Command option-injection gadget detected", "high", `(?i)--(?:exec|upload-pack|remote|config|fsmonitor|hooks-path|template|git-dir)\s*=`, 95, 94},
	{"L7.CMD.YAML_GADGET", "command-injection", "YAML/VBScript command-execution gadget detected", "high", `(?i)(?:!!python/object/(?:new|apply):|\bWScript\.Shell\b|\bExecute\s*\(\s*(?:Chr\s*\(|["']))`, 95, 94},
	{"L7.CMD.WINDOWS_CHAIN", "command-injection", "Windows command-execution chain detected", "high", `(?i)(?:;|&&|\|\||\|)\s*(?:powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd(?:\.exe)?\s*/c|certutil(?:\.exe)?|bitsadmin(?:\.exe)?)\b`, 90, 90},
	{"L7.PATH.TRAVERSAL", "path-traversal", "Filesystem traversal sequence detected", "high", `(?i)(?:^|[\\/])\.\.(?:[\\/]|$)|(?:/etc/(?:passwd|shadow|hosts)|/proc/(?:self|[0-9]+)/(?:environ|cmdline))`, 95, 94},
	{"L7.PATH.UNC", "path-traversal", "Windows UNC administrative-share path detected", "high", `(?i)\\\\[a-z0-9.\[\]:_-]{1,253}\\[a-z]\$(?:\\|$)`, 95, 94},
	{"L7.FILE.STREAM_WRAPPER", "file-inclusion", "Server-side stream-wrapper reference detected", "high", `(?i)\b(?:php|phar|zip|expect|data)://`, 90, 91},
	{"L7.SSTI.TEMPLATE_EXPR", "ssti", "Server-side template expression syntax detected", "high", `(?s)(?:\{\{.{0,512}\}\}|\{%[^%]{0,512}%\}|\$\{[^}]{1,512}\}|#\{[^}]{1,512}\}|<%=.{0,512}%>|<#\s*(?:assign|list|include|if)\b|#set\s*\()`, 75, 82},
	{"L7.SSTI.GADGET", "ssti", "Dangerous template-engine gadget or arithmetic evaluation detected", "high", `(?i)(?:<#\s*assign\b[^>]{0,256}\?new\s*\(|\?new\s*\(\s*\)|\bExecute\s*\(|__class__|\bT\s*\(\s*["'](?:java|freemarker)|#\{\s*\d{1,8}\s*[*/+]\s*\d{1,8}\s*\}|\{\{\s*\d{1,8}\s*[*/+]\s*\d{1,8}\s*\}\})`, 95, 94},
	{"L7.XXE.DECLARATION", "xxe", "XML external-entity declaration detected", "critical", `(?i)<!\s*(?:DOCTYPE|ENTITY)\b`, 105, 96},
	{"L7.XXE.EXTERNAL_SYSTEM", "xxe", "XML external SYSTEM/PUBLIC entity detected", "critical", `(?i)\b(?:SYSTEM|PUBLIC)\s+[\"'][^\"']{1,1000}[\"']`, 105, 94},
	{"L7.XXE.SCHEMA_LOCATION", "xxe", "External XML schema location detected", "high", `(?i)\bxsi:(?:schemaLocation|noNamespaceSchemaLocation)\s*=\s*["'][^"']{1,1000}["']`, 95, 94},
	{"L7.XXE.XINCLUDE", "xxe", "XInclude/XSL external include directive detected", "high", `(?i)<(?:xs|xi):include\b`, 95, 94},
	{"L7.DESERIALIZE.PHP", "deserialization", "PHP serialized object payload detected", "high", `(?s)(?:^|[^A-Za-z0-9])(?:O|C):[0-9]{1,8}:\"[^\"]{1,512}\"`, 95, 95},
	{"L7.DESERIALIZE.JAVA", "deserialization", "Java serialized-object marker detected", "high", `(?:rO0AB|\xac\xed\x00\x05)`, 95, 95},
	// M4.2: a probe for a secret-bearing deployment file (`/.env`, `/.git/config`,
	// cloud credentials) is unambiguous configuration theft, not generic recon, and
	// therefore blocks on its own (>= the default BlockScore of 90). Generic recon
	// paths stay a low-score signal in L7.SCANNER.RECON.
	{"L7.SCANNER.PROBE", "scanner", "Secret/configuration file probe detected", "high", `(?i)(?:^|[/?&=])(?:\.env(?:\.[A-Za-z0-9_.-]{1,32})?|\.git/(?:HEAD|config)|\.aws/credentials|\.docker/config\.json|\.svn/entries|\.hg/hgrc|wp-config\.php(?:\.(?:bak|old|save|swp|txt|dist))?|\.htpasswd)(?:$|[/?&#;])`, 95, 94},
	{"L7.SCANNER.RECON", "scanner", "Common vulnerability-scanner recon path detected", "medium", `(?i)(?:/phpinfo\.php|/server-status|/server-info|/actuator/(?:env|heapdump|health)|/vendor/phpunit/|/\.dockerignore|/\.well-known/security\.txt\.bak)`, 55, 86},
	// M4.2: scanner user agents are a separate, low-confidence family; combined
	// with a recon finding they raise the score without blocking plain automation
	// traffic on the UA string alone.
	{"L7.SCANNER.USER_AGENT", "scanner", "Known vulnerability-scanner user agent detected", "medium", `(?i)\b(?:sqlmap|nikto|nuclei|wpscan|gobuster|dirbuster|wfuzz|zgrab|masscan|nmap(?:\s+scripting)?|acunetix|netsparker|burp(?:suite|p)?|owasp[\s-]?zap|hydra|ffuf|feroxbuster)\b`, 55, 86},
	{"L7.CRLF.HEADER_SPLIT", "header-injection", "CRLF response-header injection syntax detected", "high", `(?i)\r?\n(?:set-cookie|location|content-length|transfer-encoding|x-[a-z0-9-]{1,64})\s*:`, 90, 92},
	{"L7.CODE.PHP_TAG", "code-injection", "Server-side PHP execution marker detected", "high", `(?i)<\?(?:php|=)`, 95, 94},
	{"L7.JNDI.LOOKUP", "injection", "JNDI lookup payload detected", "critical", `(?i)\$\{\s*jndi\s*:\s*(?:ldap|ldaps|rmi|dns|iiop)\s*:`, 110, 98},
	{"L7.LDAP.FILTER", "injection", "LDAP filter-injection syntax detected", "high", `(?i)(?:[&|]\s*\([a-z][a-z0-9-]{0,64}\s*[=~<>]|\*\(\|\(objectclass|userPassword\s*:\s*[\d.]+:?=)`, 95, 92},
	{"L7.CRLF.MAIL_COMMAND", "injection", "SMTP/IMAP command injection line detected", "high", `(?i)(?:^|\r?\n)\s*(?:RCPT\s+TO|MAIL\s+FROM|QUIT|CAPABILITY|FETCH|VRFY|EHLO|HELO)\b`, 95, 94},
	{"L7.SCANNER.SQLMAP_UA", "scanner", "Explicit SQL map scanner signature detected", "high", `(?i)\bsqlmap/\d+(?:\.\d+)+`, 95, 98},
	{"L7.SCANNER.OOB_UA", "scanner", "Out-of-band callback domain in user-agent detected", "high", `(?i)\.(?:burpcollaborator\.net|interact\.sh|oast\.(?:pro|online|fun|me|live)|dnslog\.cn)(?:[/:]|$)`, 95, 94},
	{"L7.NOSQL.OPERATOR", "nosql", "MongoDB/JavaScript query operator detected", "high", `(?i)(?:\$(?:where|ne|gt|gte|lt|lte|in|nin|or|and|not|nor|regex|expr|function|accumulator)\b["']?\s*[:=]|["']\$(?:where|ne|gt|gte|lt|lte|in|nin|or|and|not|nor|regex|expr|function|accumulator)\b["'])`, 95, 94},
	{"L7.NOSQL.DB_CHAIN", "nosql", "MongoDB database mutation/query chain detected", "high", `(?i)\bdb\.[a-z0-9_]+\.(?:find|insert|update|remove|drop|aggregate)\s*\(`, 95, 96},
	{"L7.NOSQL.WHILE", "nosql", "JavaScript while-loop injection suffix detected", "medium", `(?i);\s*while\s*\(`, 60, 88},
	{"L7.NOSQL.DOS_LOOP", "nosql", "JavaScript do/while denial-of-service loop detected", "high", `(?i)(?:do\s*\{[^}]{0,512}\}\s*while\s*\(|while\s*\(\s*[a-z_$][\w$]*\s*-\s*[a-z_$][\w$]*\s*<\s*\d+)`, 95, 94},
	{"L7.SSI.DIRECTIVE", "ssi", "Server-side include directive detected", "critical", `(?i)<!--\s*#\s*(?:exec|include|config|echo|printenv|flastmod|fsize)\b`, 95, 98},
}

func newL7PatternDetector() (*l7PatternDetector, error) {
	detector := &l7PatternDetector{rules: make([]l7PatternRule, 0, len(l7PatternDefinitions))}
	for _, definition := range l7PatternDefinitions {
		re, err := regexp.Compile(definition.pattern)
		if err != nil {
			return nil, fmt.Errorf("compile l7 rule %s: %w", definition.id, err)
		}
		detector.rules = append(detector.rules, l7PatternRule{
			id: definition.id, category: definition.category, summary: definition.summary,
			severity: definition.severity, score: definition.score, confidence: definition.confidence, re: re,
		})
	}
	detector.prefilter = newL7PrefilterAutomaton(detector.rules)
	return detector, nil
}

func (d *l7PatternDetector) Detect(ctx context.Context, req l7NormalizedRequest, _ *l7RuntimeSnapshot) ([]L7Finding, error) {
	findings := make([]L7Finding, 0, 8)
	seen := make(map[string]struct{}, len(d.rules))
	// FIND-016(b): inspect raw non-multipart body bytes for Java serialization
	// magic (\xac\xed\x00\x05) before strings.ToValidUTF8 / ToLower destroys it.
	// Multipart file uploads (part.FileName() != "") remain excluded from text WAF rules.
	if req.ContentType != "multipart/form-data" && len(req.Body) >= 4 &&
		bytes.Contains(req.Body, []byte{0xac, 0xed, 0x00, 0x05}) {
		for _, rule := range d.rules {
			if rule.id == "L7.DESERIALIZE.JAVA" {
				seen[rule.id] = struct{}{}
				findings = append(findings, newL7Finding(rule.id, rule.category, rule.severity, rule.score, rule.confidence, "body.raw", req.BodySHA256, rule.summary))
				break
			}
		}
	}
	for index, candidate := range req.Candidates {
		if index&15 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		hasRawJava := strings.Contains(candidate.Value, "\xac\xed\x00\x05")
		prefilterMask, hasNonASCII := d.prefilter.match(candidate.Value)
		var lowered string
		if hasNonASCII {
			lowered = strings.ToLower(candidate.Value)
		}
		for ruleIdx, rule := range d.rules {
			if _, exists := seen[rule.id]; exists {
				continue
			}
			if rule.id == "L7.DESERIALIZE.JAVA" && hasRawJava {
				seen[rule.id] = struct{}{}
				findings = append(findings, newL7Finding(rule.id, rule.category, rule.severity, rule.score, rule.confidence, candidate.Location, req.BodySHA256, rule.summary))
				continue
			}
			// Cheap necessary-literal prefilter: avoid executing a complex RE2
			// expression for candidates that cannot possibly match it. The filter
			// is derived from the rule's own grammar and never changes a match.
			if ruleIdx < 64 {
				if prefilterMask&(uint64(1)<<uint(ruleIdx)) == 0 {
					if !hasNonASCII || !l7PrefilterMatches(rule.id, lowered) {
						continue
					}
				}
			} else {
				if lowered == "" {
					lowered = strings.ToLower(candidate.Value)
				}
				if !l7PrefilterMatches(rule.id, lowered) {
					continue
				}
			}
			// M4.1 false-positive guard: an English sentence that merely contains
			// SQL keywords has no SQL operators and never matches a SQLi rule.
			if !l7SQLRuleGuarded(rule.category, candidate.Value) {
				continue
			}
			if !rule.re.MatchString(candidate.Value) {
				continue
			}
			seen[rule.id] = struct{}{}
			findings = append(findings, newL7Finding(rule.id, rule.category, rule.severity, rule.score, rule.confidence, candidate.Location, candidate.Value, rule.summary))
		}
	}
	return findings, nil
}

type l7SSRFDetector struct {
	urlPattern *regexp.Regexp
}

func newL7SSRFDetector() (*l7SSRFDetector, error) {
	re, err := regexp.Compile(`(?i)(?:https?|ftp|file|gopher|dict|ldap|ldaps|smb|jar|netdoc)://[^\s<>"']{1,1000}`)
	if err != nil {
		return nil, fmt.Errorf("compile l7 ssrf url detector: %w", err)
	}
	return &l7SSRFDetector{urlPattern: re}, nil
}

func (d *l7SSRFDetector) Detect(ctx context.Context, req l7NormalizedRequest, _ *l7RuntimeSnapshot) ([]L7Finding, error) {
	findings := make([]L7Finding, 0, 2)
	seen := make(map[string]struct{}, 2)
	for index, candidate := range req.Candidates {
		if index&15 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		if !strings.Contains(candidate.Value, "://") {
			continue
		}
		for _, raw := range d.urlPattern.FindAllString(candidate.Value, 16) {
			parsed, err := url.Parse(raw)
			if err != nil {
				continue
			}
			scheme := strings.ToLower(parsed.Scheme)
			if scheme != "http" && scheme != "https" {
				if _, exists := seen["scheme"]; !exists {
					seen["scheme"] = struct{}{}
					findings = append(findings, newL7Finding("L7.SSRF.DANGEROUS_SCHEME", "ssrf", "high", 80, 90, candidate.Location, raw, "Request parameter references a non-HTTP server-side URL scheme"))
				}
				continue
			}
			host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
			if host == "" {
				continue
			}
			if isSensitiveSSRFHost(host) {
				if _, exists := seen["target"]; !exists {
					seen["target"] = struct{}{}
					findings = append(findings, newL7Finding("L7.SSRF.INTERNAL_TARGET", "ssrf", "high", 85, 92, candidate.Location, raw, "Request parameter references a loopback, link-local, metadata, or private-network HTTP target"))
				}
			}
		}
	}
	return findings, nil
}

func isSensitiveSSRFHost(host string) bool {
	if host == "localhost" || host == "localhost.localdomain" || host == "metadata.google.internal" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if host == "100.100.100.200" || host == "168.63.129.16" || host == "192.0.0.192" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		ip = parseFlexibleIPv4(host)
	}
	if ip == nil {
		return false
	}
	// Shared egress classifier: loopback, private, link-local, CGNAT, cloud
	// metadata and every other special-use destination (F-13 / CHAIN-012).
	allowed, _ := ClassifyEgressDestination(ip)
	return !allowed
}

func parseFlexibleIPv4(host string) net.IP {
	parts := strings.Split(host, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return nil
	}
	values := make([]uint64, len(parts))
	for i, part := range parts {
		value, ok := parseIPv4Number(part)
		if !ok {
			return nil
		}
		values[i] = value
	}
	var numeric uint64
	switch len(values) {
	case 1:
		if values[0] > 0xffffffff {
			return nil
		}
		numeric = values[0]
	case 2:
		if values[0] > 0xff || values[1] > 0xffffff {
			return nil
		}
		numeric = values[0]<<24 | values[1]
	case 3:
		if values[0] > 0xff || values[1] > 0xff || values[2] > 0xffff {
			return nil
		}
		numeric = values[0]<<24 | values[1]<<16 | values[2]
	case 4:
		for _, value := range values {
			if value > 0xff {
				return nil
			}
		}
		numeric = values[0]<<24 | values[1]<<16 | values[2]<<8 | values[3]
	}
	return net.IPv4(byte(numeric>>24), byte(numeric>>16), byte(numeric>>8), byte(numeric))
}

func parseIPv4Number(part string) (uint64, bool) {
	if part == "" || len(part) > 10 {
		return 0, false
	}
	base := 10
	digits := part
	if len(part) > 2 && (strings.HasPrefix(part, "0x") || strings.HasPrefix(part, "0X")) {
		base = 16
		digits = part[2:]
	} else if len(part) > 1 && part[0] == '0' {
		base = 8
		digits = part[1:]
	}
	if digits == "" {
		digits = "0"
	}
	value, err := strconv.ParseUint(digits, base, 32)
	return value, err == nil
}

type l7ProtocolDetector struct{}

func (l7ProtocolDetector) Detect(ctx context.Context, req l7NormalizedRequest, _ *l7RuntimeSnapshot) ([]L7Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	findings := make([]L7Finding, 0, 5)
	contentLengths := req.Headers["content-length"]
	if len(contentLengths) > 1 {
		findings = append(findings, newL7Finding("L7.HTTP.DUPLICATE_CONTENT_LENGTH", "protocol-anomaly", "critical", 120, 98, "header.content-length", strings.Join(contentLengths, ","), "Multiple Content-Length headers were supplied"))
	}
	for _, value := range contentLengths {
		parsed, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
		if err != nil || parsed < 0 {
			findings = append(findings, newL7Finding("L7.HTTP.INVALID_CONTENT_LENGTH", "protocol-anomaly", "critical", 120, 99, "header.content-length", value, "Invalid Content-Length framing was supplied"))
			break
		}
	}
	transferEncodings := req.Headers["transfer-encoding"]
	if len(contentLengths) > 0 && len(transferEncodings) > 0 {
		findings = append(findings, newL7Finding("L7.HTTP.CL_TE_AMBIGUITY", "protocol-anomaly", "critical", 125, 99, "headers", "content-length|transfer-encoding", "Content-Length and Transfer-Encoding are simultaneously present"))
	}
	for _, value := range transferEncodings {
		parts := strings.Split(strings.ToLower(value), ",")
		if len(parts) == 0 || strings.TrimSpace(parts[len(parts)-1]) != "chunked" {
			findings = append(findings, newL7Finding("L7.HTTP.INVALID_TRANSFER_ENCODING", "protocol-anomaly", "high", 90, 95, "header.transfer-encoding", value, "Transfer-Encoding framing did not terminate in chunked"))
			break
		}
	}
	if req.Method == "TRACE" {
		findings = append(findings, newL7Finding("L7.HTTP.TRACE_METHOD", "protocol-anomaly", "medium", 50, 98, "method", req.Method, "HTTP TRACE request observed"))
	}
	return findings, nil
}

// l7EncodingDepthDetector emits an explicit finding when a value had to be
// decoded more than once. The fixpoint expansion makes the payload visible to
// the signature detectors; this detector additionally records the composed
// encoding itself as a detection signal, so an attacker cannot hide a
// signature-unknown payload behind layered encoding (F-10 / CHAIN-008).
type l7EncodingDepthDetector struct{}

func (l7EncodingDepthDetector) Detect(ctx context.Context, req l7NormalizedRequest, _ *l7RuntimeSnapshot) ([]L7Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	deepest := 0
	location := ""
	evidence := ""
	for _, candidate := range req.Candidates {
		if candidate.Depth > deepest {
			deepest = candidate.Depth
			location = candidate.Location
			evidence = candidate.Value
		}
	}
	if deepest < 2 {
		return nil, nil
	}
	return []L7Finding{newL7Finding(
		"L7.ENCODING.MULTI_LAYER", "encoding-evasion", "high", 60, 85, location, evidence,
		"Request value used layered encoding; every decoded layer was inspected and the composed encoding is a detection signal",
	)}, nil
}

type l7UploadDetector struct {
	live    *l7Runtime
	airlock *AirlockInspector
}

func (d l7UploadDetector) Detect(ctx context.Context, req l7NormalizedRequest, snapshot *l7RuntimeSnapshot) ([]L7Finding, error) {
	if req.ContentType != "multipart/form-data" || len(req.Body) == 0 {
		return nil, nil
	}
	values := req.Headers["content-type"]
	if len(values) == 0 {
		return nil, nil
	}
	_, params, err := mime.ParseMediaType(values[0])
	if err != nil || params["boundary"] == "" || len(params["boundary"]) > 200 {
		return []L7Finding{newL7Finding("L7.UPLOAD.INVALID_MULTIPART", "file-upload", "high", 80, 92, "body.multipart", req.BodySHA256, "Malformed multipart upload framing detected")}, nil
	}
	cfg := snapshot.cfg
	reader := multipart.NewReader(bytes.NewReader(req.Body), params["boundary"])
	findings := make([]L7Finding, 0, 2)
	parts := 0
	progressSeen := false
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		part, nextErr := reader.NextPart()
		if nextErr == io.EOF {
			break
		}
		if nextErr != nil {
			findings = append(findings, newL7Finding("L7.UPLOAD.INVALID_MULTIPART", "file-upload", "high", 80, 96, "body.multipart", req.BodySHA256, "Malformed multipart upload framing detected"))
			break
		}
		parts++
		if parts > cfg.MaxMultipartParts {
			findings = append(findings, newL7Finding("L7.UPLOAD.PART_BUDGET", "file-upload", "high", 75, 99, "body.multipart", req.BodySHA256, "Multipart part budget exceeded"))
			break
		}
		// PHP processes the session upload-progress handler before any application script runs,
		// which is exactly the path a WAF loaded through auto_prepend_file cannot protect. The
		// field name is the observable trigger of that handler family; it is flagged once per
		// request and is administrable like every other built-in L7 rule.
		if !progressSeen && phpUploadProgressField(part.FormName()) {
			progressSeen = true
			findings = append(findings, newL7Finding(
				"L7.PHP.SESSION_UPLOAD_PROGRESS", "php-upload-progress", "critical", 110, 96,
				"body.multipart.field", req.BodySHA256,
				"PHP session upload-progress field detected; PHP handles this request before application code, the suspected exploit surface of the disclosed PHP vulnerability",
			))
		}
		filename := part.FileName()
		if filename == "" {
			_ = part.Close()
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(part, int64(cfg.MaxUploadBytes)+1))
		_ = part.Close()
		if readErr != nil {
			continue
		}
		if len(data) > cfg.MaxUploadBytes {
			// FIND-016(a): fail closed (>= default BlockScore 90) and still enforce
			// extension/Airlock checks on the bounded prefix so oversized script
			// uploads (.php, .jsp, etc.) cannot bypass Airlock.
			findings = append(findings, newL7Finding("L7.UPLOAD.SIZE_BUDGET", "file-upload", "high", 95, 99, "upload."+safeLocationKey(filename), req.BodySHA256, "Uploaded file exceeds the inline inspection budget"))
			if d.airlock != nil && cfg.MaxUploadBytes > 0 {
				if result, inspectErr := d.airlock.InspectBytes(filename, data[:cfg.MaxUploadBytes]); inspectErr != nil && result != nil {
					findings = append(findings, newL7Finding("L7.UPLOAD."+result.ThreatType, "file-upload", "critical", clampScore(result.RiskScore), 96, "upload."+safeLocationKey(filename), result.SHA256, "Airlock rejected an oversized uploaded object"))
				}
			} else {
				ext := strings.ToLower(filepath.Ext(filename))
				if _, scriptable := scriptCapableExtensions[ext]; scriptable {
					findings = append(findings, newL7Finding("L7.UPLOAD.SCRIPT_CAPABLE_UPLOAD", "file-upload", "critical", 160, 96, "upload."+safeLocationKey(filename), req.BodySHA256, "Oversized upload carries a script-capable extension"))
				}
			}
			continue
		}
		if d.airlock == nil {
			continue
		}
		result, inspectErr := d.airlock.InspectBytes(filename, data)
		if inspectErr != nil && result != nil {
			findings = append(findings, newL7Finding("L7.UPLOAD."+result.ThreatType, "file-upload", "critical", clampScore(result.RiskScore), 96, "upload."+safeLocationKey(filename), result.SHA256, "Airlock rejected an uploaded object"))
		}
		if len(findings) >= 8 {
			break
		}
	}
	return findings, nil
}

// phpUploadProgressField matches the default session.upload_progress.name multipart field name.
// The directive is configurable, but the default form is what an attacker can target on a host
// that never changed it; array forms (name[]) keep the prefix and are matched as well.
func phpUploadProgressField(name string) bool {
	normalized := strings.ToUpper(strings.TrimSpace(name))
	return normalized == "PHP_SESSION_UPLOAD_PROGRESS" || strings.HasPrefix(normalized, "PHP_SESSION_UPLOAD_PROGRESS")
}

func newL7Finding(id, category, severity string, score, confidence int, location, evidence, summary string) L7Finding {
	digest := sha256.Sum256([]byte(evidence))
	return L7Finding{
		RuleID: id, Category: category, Severity: severity, Score: clampScore(score), Confidence: clampPercent(confidence),
		Location: location, EvidenceSHA256: hex.EncodeToString(digest[:]), Summary: summary,
	}
}

func clampScore(score int) int {
	if score < 0 {
		return 0
	}
	if score > 250 {
		return 250
	}
	return score
}

func clampPercent(value int) int {
	if value < 0 {
		return 0
	}
	if value > 100 {
		return 100
	}
	return value
}

func aggregateL7Findings(findings []L7Finding) (int, int, []L7Finding) {
	if len(findings) == 0 {
		return 0, 0, []L7Finding{}
	}
	byRule := make(map[string]L7Finding, len(findings))
	for _, finding := range findings {
		if existing, ok := byRule[finding.RuleID]; !ok || finding.Score > existing.Score {
			byRule[finding.RuleID] = finding
		}
	}
	unique := make([]L7Finding, 0, len(byRule))
	categoryMax := make(map[string]int)
	confidence := 0
	for _, finding := range byRule {
		unique = append(unique, finding)
		if finding.Score > categoryMax[finding.Category] {
			categoryMax[finding.Category] = finding.Score
		}
		if finding.Confidence > confidence {
			confidence = finding.Confidence
		}
	}
	sort.Slice(unique, func(i, j int) bool {
		if unique[i].Score == unique[j].Score {
			return unique[i].RuleID < unique[j].RuleID
		}
		return unique[i].Score > unique[j].Score
	})
	categoryScores := make([]int, 0, len(categoryMax))
	for _, score := range categoryMax {
		categoryScores = append(categoryScores, score)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(categoryScores)))
	score := 0
	weights := []int{1, 2, 4, 8}
	for i, value := range categoryScores {
		if i >= len(weights) {
			break
		}
		score += value / weights[i]
	}
	return clampScore(score), confidence, unique
}
