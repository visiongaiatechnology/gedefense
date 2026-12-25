package config

// Parser-cell profile bounds shared by the bootstrap validation, the
// administrable parser_cells namespace and the helper payload parser.
const (
	ParserCellsMaxProfiles       = 16
	ParserCellsMaxProfileIDBytes = 64
)

// ParserCellProfileValid reports whether profile is a protocol-safe parser-cell
// profile id (non-empty, at most ParserCellsMaxProfileIDBytes, letters, digits,
// '.', '_' or '-' only). The same check gates startup config and live payloads.
func ParserCellProfileValid(profile string) bool {
	if profile == "" || len(profile) > ParserCellsMaxProfileIDBytes {
		return false
	}
	for _, character := range profile {
		switch {
		case character >= 'a' && character <= 'z':
		case character >= 'A' && character <= 'Z':
		case character >= '0' && character <= '9':
		case character == '.', character == '_', character == '-':
		default:
			return false
		}
	}
	return true
}
