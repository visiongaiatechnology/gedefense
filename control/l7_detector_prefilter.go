// STATUS: DIAMANT VGT SUPREME
package main

// Cheap literal prefilters for the regex rule set. A prefilter is a necessary
// substring of every regex match; when none of the alternatives is present the
// expensive RE2 execution is skipped. The map is keyed by the immutable rule ID;
// a missing or empty entry means "no prefilter" and preserves the full regex.
//
// This keeps the 6.4.3 rules affordable on the proxy hot path without weakening
// any rule: a match that lacks all necessary literals cannot exist.

import "strings"

var l7RulePrefilters = map[string][]string{
	"L7.SQLI.UNION_SELECT":        {"union", "select"},
	"L7.SQLI.BOOLEAN_TAUTOLOGY":   {"="},
	"L7.SQLI.TIME_DELAY":          {"sleep", "benchmark", "pg_sleep", "waitfor"},
	"L7.SQLI.STACKED_QUERY":       {";"},
	"L7.SQLI.SUBQUERY_PROBE":      {"select"},
	"L7.SQLI.COMMENT_OBFUSCATION": {"/*", "*/"},
	"L7.SQLI.SCHEMA_PROBE":        {"information_schema", "group_concat", "pg_catalog", "extractvalue", "updatexml", "load_file", "into", "union"},
	"L7.SQLI.MSSQL_GADGET":        {"declare", "waitfor", "convert", "master", "msdb", "xp_cmdshell", "sp_", "sys.fn_", "json_"},
	"L7.XSS.SCRIPT_TAG":           {"script"},
	"L7.XSS.EVENT_HANDLER":        {"on"},
	"L7.XSS.ACTIVE_URI":           {"javascript", "vbscript"},
	"L7.XSS.IFRAME_SRCDOC":        {"iframe"},
	"L7.XSS.PROTO_POLLUTION":      {"__proto__", "constructor"},
	"L7.XSS.JS_GADGET":            {"alert", "confirm", "prompt"},
	"L7.XSS.DOM_ACCESS":           {"document"},
	"L7.CMD.SHELL_CHAIN":          {";", "&&", "||", "|"},
	"L7.CMD.SUBSTITUTION":         {"$(", "`"},
	"L7.CMD.SHELLSHOCK":           {"{"},
	"L7.CMD.SHELL_IFS":            {"ifs", "set", "getent", "wget", "curl"},
	"L7.CMD.OPTION_INJECTION":     {"--"},
	"L7.CMD.YAML_GADGET":          {"!!python", "wscript", "execute"},
	"L7.CMD.WINDOWS_CHAIN":        {"powershell", "pwsh", "cmd", "certutil", "bitsadmin"},
	"L7.PATH.TRAVERSAL":           {"..", "/etc/", "/proc/"},
	"L7.PATH.UNC":                 {"\\\\", "\\c$", "\\d$"},
	"L7.FILE.STREAM_WRAPPER":      {"://"},
	"L7.SSTI.TEMPLATE_EXPR":       {"{{", "{%", "${", "#{", "<%", "<#", "#set"},
	"L7.SSTI.GADGET":              {"<#", "?new", "execute", "__class__", "#{", "{{", "java", "freemarker"},
	"L7.XXE.DECLARATION":          {"<!", "doctype", "entity"},
	"L7.XXE.EXTERNAL_SYSTEM":      {"system", "public"},
	"L7.XXE.SCHEMA_LOCATION":      {"xsi:"},
	"L7.XXE.XINCLUDE":             {"<xs:", "<xi:"},
	"L7.DESERIALIZE.PHP":          {"o:", "c:"},
	"L7.DESERIALIZE.JAVA":         {"ro0ab", "%ac%ed", "\xac\xed", "¬í"},
	"L7.SCANNER.PROBE":            {".env", ".git", ".aws", ".docker", ".svn", ".hg", "wp-config", ".htpasswd"},
	"L7.SCANNER.RECON":            {"/phpinfo", "/server-status", "/server-info", "/actuator", "/vendor/phpunit", "/.dockerignore", "security.txt"},
	"L7.SCANNER.USER_AGENT":       {"sqlmap", "nikto", "nuclei", "wpscan", "gobuster", "dirbuster", "wfuzz", "zgrab", "masscan", "nmap", "acunetix", "netsparker", "burp", "owasp", "hydra", "ffuf", "feroxbuster"},
	"L7.SCANNER.SQLMAP_UA":        {"sqlmap"},
	"L7.SCANNER.OOB_UA":           {"burpcollaborator", "interact.sh", "oast.", "dnslog"},
	"L7.CRLF.HEADER_SPLIT":        {"set-cookie", "location", "content-length", "transfer-encoding", "x-"},
	"L7.CRLF.MAIL_COMMAND":        {"rcpt", "mail", "quit", "capability", "fetch", "vrfy", "ehlo", "helo"},
	"L7.CODE.PHP_TAG":             {"<?"},
	"L7.JNDI.LOOKUP":              {"jndi"},
	"L7.LDAP.FILTER":              {"(", "userpassword"},
	"L7.NOSQL.OPERATOR":           {"$"},
	"L7.NOSQL.DB_CHAIN":           {"db."},
	"L7.NOSQL.WHILE":              {"while"},
	"L7.NOSQL.DOS_LOOP":           {"while"},
	"L7.SSI.DIRECTIVE":            {"<!--"},
	"L7.ENCODING.OVERLONG_UTF8":   {"%c0", "%c1", "\xc0", "\xc1", "à", "á"},
}

var l7RuleSecondaryPrefilters = map[string][]string{
	"L7.SQLI.BOOLEAN_TAUTOLOGY": {"or", "and"},
	"L7.SQLI.STACKED_QUERY":     {"select", "insert", "update", "delete", "drop", "alter", "create", "exec"},
	"L7.XSS.EVENT_HANDLER":      {"="},
	"L7.CMD.SHELL_CHAIN":        {"sh", "curl", "wget", "nc", "socat", "python", "perl", "php", "ruby", "cat", "id", "whoami", "uname", "hostname", "ls", "ifconfig", "ip", "ps", "env", "base64", "sed", "awk", "grep", "find", "chmod", "chown", "rm", "mv", "cp", "echo", "printf", "tee", "tr", "nslookup", "dig", "ping"},
	"L7.LDAP.FILTER":            {"=", "~", "<", ">", "objectclass"},
	"L7.NOSQL.OPERATOR":         {"where", "ne", "gt", "lt", "in", "or", "and", "not", "nor", "regex", "expr", "function", "accumulator"},
}

func l7PrefilterMatches(ruleID, lowered string) bool {
	if !l7AnySubstring(lowered, l7RulePrefilters[ruleID]) {
		return false
	}
	if !l7AnySubstring(lowered, l7RuleSecondaryPrefilters[ruleID]) {
		return false
	}
	return true
}

func l7AnySubstring(lowered string, needles []string) bool {
	if len(needles) == 0 {
		return true
	}
	for _, needle := range needles {
		if strings.Contains(lowered, needle) {
			return true
		}
	}
	return false
}

// l7PrefilterAutomaton evaluates all rule prefilters in a single linear pass
// over a candidate string, folding ASCII uppercase on the fly so ASCII inputs
// avoid both strings.ToLower allocations and per-rule scans.
type l7PrefilterAutomaton struct {
	nodes          []l7ACNode
	unprefiltered1 uint64
	unprefiltered2 uint64
}

type l7ACNode struct {
	next  [256]int32
	mask1 uint64
	mask2 uint64
}

func newL7PrefilterAutomaton(rules []l7PatternRule) *l7PrefilterAutomaton {
	automaton := &l7PrefilterAutomaton{
		nodes: make([]l7ACNode, 1, 512),
	}
	if len(rules) > 64 {
		// Safety fallback if the rule set ever grows past 64 rules.
		automaton.unprefiltered1 = ^uint64(0)
		automaton.unprefiltered2 = ^uint64(0)
		return automaton
	}
	type trieBuildNode struct {
		next  map[byte]int32
		fail  int32
		mask1 uint64
		mask2 uint64
	}
	trie := []trieBuildNode{{next: make(map[byte]int32)}}
	insertList := func(bit uint64, list []string, isSecondary bool) uint64 {
		if len(list) == 0 {
			return bit
		}
		var unpref uint64
		for _, lit := range list {
			if lit == "" {
				unpref |= bit
				continue
			}
			state := int32(0)
			for i := 0; i < len(lit); i++ {
				b := lit[i]
				if b >= 'A' && b <= 'Z' {
					b += 'a' - 'A'
				}
				nxt, exists := trie[state].next[b]
				if !exists {
					nxt = int32(len(trie))
					trie[state].next[b] = nxt
					trie = append(trie, trieBuildNode{next: make(map[byte]int32)})
				}
				state = nxt
			}
			if isSecondary {
				trie[state].mask2 |= bit
			} else {
				trie[state].mask1 |= bit
			}
		}
		return unpref
	}
	for ruleIdx, rule := range rules {
		bit := uint64(1) << uint(ruleIdx)
		automaton.unprefiltered1 |= insertList(bit, l7RulePrefilters[rule.id], false)
		automaton.unprefiltered2 |= insertList(bit, l7RuleSecondaryPrefilters[rule.id], true)
	}

	automaton.nodes = make([]l7ACNode, len(trie))
	queue := make([]int32, 0, len(trie))
	for b := 0; b < 256; b++ {
		if nxt, exists := trie[0].next[byte(b)]; exists {
			automaton.nodes[0].next[b] = nxt
			queue = append(queue, nxt)
		}
	}
	for head := 0; head < len(queue); head++ {
		state := queue[head]
		fail := trie[state].fail
		trie[state].mask1 |= trie[fail].mask1
		trie[state].mask2 |= trie[fail].mask2
		automaton.nodes[state].mask1 = trie[state].mask1
		automaton.nodes[state].mask2 = trie[state].mask2
		for b := 0; b < 256; b++ {
			if nxt, exists := trie[state].next[byte(b)]; exists {
				trie[nxt].fail = automaton.nodes[fail].next[b]
				automaton.nodes[state].next[b] = nxt
				queue = append(queue, nxt)
			} else {
				automaton.nodes[state].next[b] = automaton.nodes[fail].next[b]
			}
		}
	}
	return automaton
}

func (a *l7PrefilterAutomaton) match(value string) (mask uint64, hasNonASCII bool) {
	mask1 := a.unprefiltered1
	mask2 := a.unprefiltered2
	nodes := a.nodes
	state := int32(0)
	for i := 0; i < len(value); i++ {
		b := value[i]
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		} else if b >= 0x80 {
			hasNonASCII = true
		}
		state = nodes[state].next[b]
		mask1 |= nodes[state].mask1
		mask2 |= nodes[state].mask2
	}
	return mask1 & mask2, hasNonASCII
}
