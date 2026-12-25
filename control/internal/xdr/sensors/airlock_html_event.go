package sensors

// Context-sensitive detection for HTML event-handler attributes.
//
// The historical htmlActiveContentPattern matched `\bon[a-z]+\s*=` anywhere in
// an opaque request body. That rejected benign text such as `online=true` or
// `only=2` (GF-007), while still needing to catch `<img src=x onerror=...>` and
// `<body onload=...>`. An event handler only carries active meaning as an
// attribute name inside a real start tag, so the scanner below tracks tag and
// attribute-name state across arbitrary chunk boundaries. It never evaluates
// or renders input.

type htmlEventScanState uint8

const (
	htmlScanText htmlEventScanState = iota
	htmlScanTagOpen
	htmlScanMarkup
	htmlScanTagName
	htmlScanBeforeAttr
	htmlScanAttrName
	htmlScanAfterAttrName
	htmlScanBeforeValue
	htmlScanQuotedValue
	htmlScanUnquotedValue
)

// htmlActiveEventScan is a small streaming state machine. It only records
// whether an `on[a-z]+` attribute name is followed by `=` inside a tag; values
// (quoted or unquoted) and plain text are not treated as attribute names.
type htmlActiveEventScan struct {
	state   htmlEventScanState
	quote   byte
	name    [32]byte
	nameLen int
	found   bool
}

func isASCIIAlpha(b byte) bool { return b >= 'a' && b <= 'z' }
func isHTMLSpaceByte(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n' || b == '\f' || b == '\v'
}
func isHTMLAttrNameByte(b byte) bool {
	return isASCIIAlpha(b) || (b >= '0' && b <= '9') || b == '-' || b == '_' || b == ':'
}

func (s *htmlActiveEventScan) observe(chunk []byte) {
	if s.found {
		return
	}
	for _, raw := range chunk {
		b := raw
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		s.step(b)
		if s.found {
			return
		}
	}
}

func (s *htmlActiveEventScan) appendName(b byte) {
	if s.nameLen < len(s.name) {
		s.name[s.nameLen] = b
		s.nameLen++
	}
}

func (s *htmlActiveEventScan) markEventName() {
	// Attribute names are already ASCII-lowercased by observe().
	if s.nameLen < 3 || s.name[0] != 'o' || s.name[1] != 'n' {
		return
	}
	for i := 2; i < s.nameLen; i++ {
		if !isASCIIAlpha(s.name[i]) {
			return
		}
	}
	s.found = true
}

func (s *htmlActiveEventScan) step(b byte) {
	switch s.state {
	case htmlScanText:
		if b == '<' {
			s.state = htmlScanTagOpen
		}
	case htmlScanTagOpen:
		switch {
		case b == '<':
			// A new '<' starts a fresh potential tag.
			s.state = htmlScanTagOpen
		case b == '!' || b == '?':
			s.state = htmlScanMarkup
		case isASCIIAlpha(b) || b == '/':
			s.state = htmlScanTagName
		default:
			s.state = htmlScanText
		}
	case htmlScanMarkup:
		if b == '>' {
			s.state = htmlScanText
		}
	case htmlScanTagName:
		switch {
		case b == '>':
			s.state = htmlScanText
		case isHTMLSpaceByte(b) || b == '/':
			s.state = htmlScanBeforeAttr
		}
	case htmlScanBeforeAttr:
		switch {
		case isHTMLSpaceByte(b) || b == '/':
			// Attribute separator.
		case b == '>':
			s.state = htmlScanText
		case isHTMLAttrNameByte(b):
			s.nameLen = 0
			s.appendName(b)
			s.state = htmlScanAttrName
		}
	case htmlScanAttrName:
		switch {
		case isHTMLAttrNameByte(b):
			s.appendName(b)
		case b == '=':
			s.markEventName()
			s.state = htmlScanBeforeValue
		case isHTMLSpaceByte(b):
			s.state = htmlScanAfterAttrName
		case b == '>':
			s.state = htmlScanText
		case b == '/':
			s.state = htmlScanBeforeAttr
		}
	case htmlScanAfterAttrName:
		switch {
		case isHTMLSpaceByte(b):
			// Still between the attribute name and a possible '='.
		case b == '=':
			s.markEventName()
			s.state = htmlScanBeforeValue
		case b == '>':
			s.state = htmlScanText
		case b == '/':
			s.state = htmlScanBeforeAttr
		case isHTMLAttrNameByte(b):
			// Previous token was a valueless boolean attribute; this starts
			// the next attribute name.
			s.nameLen = 0
			s.appendName(b)
			s.state = htmlScanAttrName
		default:
			s.state = htmlScanBeforeAttr
		}
	case htmlScanBeforeValue:
		switch {
		case isHTMLSpaceByte(b):
			// Skip whitespace before the attribute value.
		case b == '"' || b == '\'':
			s.quote = b
			s.state = htmlScanQuotedValue
		case b == '>':
			s.state = htmlScanText
		default:
			s.state = htmlScanUnquotedValue
		}
	case htmlScanQuotedValue:
		if b == s.quote {
			s.state = htmlScanBeforeAttr
		}
	case htmlScanUnquotedValue:
		switch {
		case isHTMLSpaceByte(b):
			s.state = htmlScanBeforeAttr
		case b == '>':
			s.state = htmlScanText
		}
	}
}

// observeHTMLActiveEventAttributes feeds bytes to the shared per-object scanner
// and folds a detection into the existing aggregate htmlActiveContent signal.
func (s *airlockContentSignals) observeHTMLActiveEventAttributes(chunk []byte) {
	if s.htmlActiveContent {
		return
	}
	s.htmlEvent.observe(chunk)
	if s.htmlEvent.found {
		s.htmlActiveContent = true
	}
}
