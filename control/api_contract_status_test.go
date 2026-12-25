// STATUS: DIAMANT VGT SUPREME
//
// Extraction of the GET /api/v1/status top-level JSON keys: resolve the
// route to its handler, follow the success writeJSON response to its
// composite literal and enumerate JSON tags (embedded structs promoted,
// omitempty/omitzero optional). Custom marshalers fail closed.

package main

import (
	"fmt"
	"go/ast"
	"go/token"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
// Status top-level key extraction
// ---------------------------------------------------------------------------

type apiContractStatusKeys struct {
	Required []string
	Optional []string
}

type apiContractHandlerFunc struct {
	File *apiContractFile
	Decl *ast.FuncDecl
}

type apiContractStatusCandidate struct {
	position string
	okStatus bool
	literal  *ast.CompositeLit
}

// apiContractExtractStatusKeys derives the GET /api/v1/status top-level keys
// from the handler's success response composite literal and its JSON tags.
func apiContractExtractStatusKeys(module *apiContractModule, control apiContractControlExtraction) (apiContractStatusKeys, error) {
	var registration *apiContractRouteRegistration
	for i := range control.Registrations {
		candidate := &control.Registrations[i]
		if candidate.Route.Method != "GET" || candidate.Route.Path != "/api/v1/status" {
			continue
		}
		if registration != nil {
			return apiContractStatusKeys{}, fmt.Errorf("GET /api/v1/status is registered more than once")
		}
		registration = candidate
	}
	if registration == nil {
		return apiContractStatusKeys{}, fmt.Errorf("GET /api/v1/status is not registered; cannot derive the status contract")
	}
	handler, err := apiContractFindHandlerFunc(module, *registration)
	if err != nil {
		return apiContractStatusKeys{}, err
	}
	return apiContractExtractStatusKeysFromHandler(module, handler)
}

func apiContractFindHandlerFunc(module *apiContractModule, registration apiContractRouteRegistration) (*apiContractHandlerFunc, error) {
	if registration.HandlerName == "" {
		return nil, fmt.Errorf("%s: cannot resolve the handler function of %s", registration.Position, registration.Route.String())
	}
	regDir := filepath.ToSlash(filepath.Dir(registration.File))
	var sameDir, all []*apiContractHandlerFunc
	for i := range module.Files {
		file := &module.Files[i]
		for _, decl := range file.AST.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name.Name != registration.HandlerName {
				continue
			}
			candidate := &apiContractHandlerFunc{File: file, Decl: fn}
			all = append(all, candidate)
			if file.Dir == regDir {
				sameDir = append(sameDir, candidate)
			}
		}
	}
	chosen := sameDir
	if len(chosen) == 0 {
		chosen = all
	}
	if len(chosen) == 0 {
		return nil, fmt.Errorf("%s: handler function %q of %s not found in the scanned sources", registration.Position, registration.HandlerName, registration.Route.String())
	}
	if len(chosen) > 1 {
		positions := make([]string, 0, len(chosen))
		for _, candidate := range chosen {
			pos := module.Fset.Position(candidate.Decl.Pos())
			positions = append(positions, fmt.Sprintf("%s:%d", candidate.File.Path, pos.Line))
		}
		return nil, fmt.Errorf("%s: handler function %q is ambiguous (%s)", registration.Position, registration.HandlerName, strings.Join(positions, ", "))
	}
	if chosen[0].Decl.Body == nil {
		return nil, fmt.Errorf("%s: handler function %q has no body", registration.Position, registration.HandlerName)
	}
	return chosen[0], nil
}

func apiContractExtractStatusKeysFromHandler(module *apiContractModule, handler *apiContractHandlerFunc) (apiContractStatusKeys, error) {
	var candidates []apiContractStatusCandidate
	ast.Inspect(handler.Decl.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		if !strings.Contains(apiContractCalleeLeafName(call.Fun), "writeJSON") || len(call.Args) < 2 {
			return true
		}
		responseArgs := call.Args[1:]
		if len(call.Args) >= 3 {
			responseArgs = call.Args[2:]
		}
		for _, arg := range responseArgs {
			literal := apiContractResolveResponseLiteral(handler.Decl.Body, arg)
			if literal == nil {
				continue
			}
			pos := module.Fset.Position(call.Pos())
			candidates = append(candidates, apiContractStatusCandidate{
				position: fmt.Sprintf("%s:%d", handler.File.Path, pos.Line),
				okStatus: apiContractStatusArgumentIsOK(call.Args[1]),
				literal:  literal,
			})
		}
		return true
	})
	if len(candidates) == 0 {
		return apiContractStatusKeys{}, fmt.Errorf("%s: no JSON response composite literal linked to a writeJSON* call was found in handler %q", handler.File.Path, handler.Decl.Name.Name)
	}
	selected := candidates
	var okCandidates []apiContractStatusCandidate
	for _, candidate := range candidates {
		if candidate.okStatus {
			okCandidates = append(okCandidates, candidate)
		}
	}
	if len(okCandidates) == 1 {
		selected = okCandidates
	}
	if len(selected) != 1 {
		positions := make([]string, 0, len(selected))
		for _, candidate := range selected {
			positions = append(positions, candidate.position)
		}
		return apiContractStatusKeys{}, fmt.Errorf("%s: status handler %q has %d success response literals (at %s); the contract expects one",
			handler.File.Path, handler.Decl.Name.Name, len(selected), strings.Join(positions, ", "))
	}
	return apiContractKeysFromResponseLiteral(module, handler.File.Dir, selected[0].literal)
}

func apiContractStatusArgumentIsOK(expr ast.Expr) bool {
	text := apiContractExprText(apiContractUnparen(expr))
	return text == "200" || text == "http.StatusOK" || strings.HasSuffix(text, ".StatusOK")
}

// apiContractResolveResponseLiteral follows the writeJSON value argument to a
// composite literal, either directly, through an address-of expression or via a
// local variable assigned in the handler body.
func apiContractResolveResponseLiteral(body *ast.BlockStmt, expr ast.Expr) *ast.CompositeLit {
	expr = apiContractUnparen(expr)
	if unary, ok := expr.(*ast.UnaryExpr); ok && unary.Op == token.AND {
		expr = apiContractUnparen(unary.X)
	}
	if literal, ok := expr.(*ast.CompositeLit); ok {
		return literal
	}
	ident, ok := expr.(*ast.Ident)
	if !ok {
		return nil
	}
	var found *ast.CompositeLit
	ast.Inspect(body, func(node ast.Node) bool {
		if found != nil {
			return false
		}
		switch stmt := node.(type) {
		case *ast.AssignStmt:
			if len(stmt.Lhs) != len(stmt.Rhs) {
				return true
			}
			for i, lhs := range stmt.Lhs {
				id, ok := lhs.(*ast.Ident)
				if !ok || id.Name != ident.Name {
					continue
				}
				if literal := apiContractCompositeLiteralValue(stmt.Rhs[i]); literal != nil {
					found = literal
					return false
				}
			}
		case *ast.ValueSpec:
			for i, name := range stmt.Names {
				if name.Name != ident.Name || i >= len(stmt.Values) {
					continue
				}
				if literal := apiContractCompositeLiteralValue(stmt.Values[i]); literal != nil {
					found = literal
					return false
				}
			}
		}
		return true
	})
	return found
}

func apiContractCompositeLiteralValue(expr ast.Expr) *ast.CompositeLit {
	expr = apiContractUnparen(expr)
	if unary, ok := expr.(*ast.UnaryExpr); ok && unary.Op == token.AND {
		expr = apiContractUnparen(unary.X)
	}
	literal, _ := expr.(*ast.CompositeLit)
	return literal
}

func apiContractKeysFromResponseLiteral(module *apiContractModule, pkgDir string, literal *ast.CompositeLit) (apiContractStatusKeys, error) {
	if literal.Type == nil {
		return apiContractStatusKeys{}, fmt.Errorf("status response is an untyped composite literal; the top-level type cannot be resolved")
	}
	switch typ := literal.Type.(type) {
	case *ast.MapType:
		required := make(map[string]bool)
		for _, element := range literal.Elts {
			kv, ok := element.(*ast.KeyValueExpr)
			if !ok {
				return apiContractStatusKeys{}, fmt.Errorf("status map literal contains a non key/value element")
			}
			basic, ok := kv.Key.(*ast.BasicLit)
			if !ok || basic.Kind != token.STRING {
				return apiContractStatusKeys{}, fmt.Errorf("status map literal key %s is not a string literal", apiContractExprText(kv.Key))
			}
			key, err := strconv.Unquote(basic.Value)
			if err != nil {
				return apiContractStatusKeys{}, fmt.Errorf("unquote status map key %s: %w", basic.Value, err)
			}
			if key == "" {
				return apiContractStatusKeys{}, fmt.Errorf("status map literal contains an empty key")
			}
			if required[key] {
				return apiContractStatusKeys{}, fmt.Errorf("status map literal contains duplicate key %q", key)
			}
			required[key] = true
		}
		keys := make([]string, 0, len(required))
		for key := range required {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		return apiContractStatusKeys{Required: keys, Optional: []string{}}, nil
	case *ast.Ident:
		required, optional, err := apiContractStructJSONKeys(module, pkgDir, typ.Name)
		if err != nil {
			return apiContractStatusKeys{}, err
		}
		return apiContractStatusKeys{Required: required, Optional: optional}, nil
	case *ast.SelectorExpr:
		required, optional, err := apiContractStructJSONKeys(module, pkgDir, typ.Sel.Name)
		if err != nil {
			return apiContractStatusKeys{}, err
		}
		return apiContractStatusKeys{Required: required, Optional: optional}, nil
	default:
		return apiContractStatusKeys{}, fmt.Errorf("unsupported status response literal type %s", apiContractExprText(literal.Type))
	}
}

type apiContractKeyCollector struct {
	required map[string]bool
	optional map[string]bool
}

func (c *apiContractKeyCollector) add(key string, optional bool) error {
	if key == "" {
		return fmt.Errorf("empty JSON key")
	}
	if c.required[key] || c.optional[key] {
		return fmt.Errorf("duplicate JSON key %q; encoding/json field conflict resolution is not modeled", key)
	}
	if optional {
		c.optional[key] = true
	} else {
		c.required[key] = true
	}
	return nil
}

func apiContractStructJSONKeys(module *apiContractModule, pkgDir, typeName string) ([]string, []string, error) {
	collector := &apiContractKeyCollector{required: make(map[string]bool), optional: make(map[string]bool)}
	if err := apiContractCollectStructKeys(module, pkgDir, typeName, false, nil, collector); err != nil {
		return nil, nil, err
	}
	required := make([]string, 0, len(collector.required))
	for key := range collector.required {
		required = append(required, key)
	}
	optional := make([]string, 0, len(collector.optional))
	for key := range collector.optional {
		optional = append(optional, key)
	}
	sort.Strings(required)
	sort.Strings(optional)
	return required, optional, nil
}

// apiContractCollectStructKeys recursively enumerates the JSON keys of a struct
// type, promoting embedded structs. Embedded pointers downgrade promoted keys
// to optional (a nil embedded pointer omits them). Tag-level omitempty and
// omitzero mark a key optional; without them the key is required.
func apiContractCollectStructKeys(module *apiContractModule, pkgDir, typeName string, forceOptional bool, stack []string, collector *apiContractKeyCollector) error {
	if len(stack) > 32 {
		return fmt.Errorf("type %s: embedding depth exceeds 32", typeName)
	}
	for _, seen := range stack {
		if seen == typeName {
			return fmt.Errorf("type %s: recursive embedding is not supported", typeName)
		}
	}
	if apiContractTypeHasMethod(module, typeName, "MarshalJSON") {
		return fmt.Errorf("type %s defines MarshalJSON; the status key extractor does not model custom JSON marshalers", typeName)
	}
	structType, err := apiContractResolveStruct(module, pkgDir, typeName)
	if err != nil {
		return err
	}
	stack = append(stack, typeName)
	for _, field := range structType.Fields.List {
		tagName, omitEmpty, skip, err := apiContractJSONFieldTag(field)
		if err != nil {
			return fmt.Errorf("type %s: %w", typeName, err)
		}
		if skip {
			continue
		}
		if len(field.Names) == 0 {
			if tagName != "" {
				if err := collector.add(tagName, omitEmpty || forceOptional); err != nil {
					return fmt.Errorf("type %s: %w", typeName, err)
				}
				continue
			}
			embeddedName, pointer, ok := apiContractNamedType(field.Type)
			if !ok {
				return fmt.Errorf("type %s: embedded field %q is not a named struct type", typeName, apiContractExprText(field.Type))
			}
			if err := apiContractCollectStructKeys(module, pkgDir, embeddedName, forceOptional || pointer, stack, collector); err != nil {
				return err
			}
			continue
		}
		for _, name := range field.Names {
			if !ast.IsExported(name.Name) {
				continue
			}
			key := name.Name
			if tagName != "" {
				key = tagName
			}
			if err := collector.add(key, omitEmpty || forceOptional); err != nil {
				return fmt.Errorf("type %s: %w", typeName, err)
			}
		}
	}
	return nil
}

// apiContractJSONFieldTag returns the JSON key name (empty means "use the Go
// field name or promote an embedded field"), the omitempty/omitzero flag and
// whether the field is ignored entirely (json:"-").
func apiContractJSONFieldTag(field *ast.Field) (name string, omitEmpty bool, skip bool, err error) {
	if field.Tag == nil {
		return "", false, false, nil
	}
	raw, err := strconv.Unquote(field.Tag.Value)
	if err != nil {
		return "", false, false, fmt.Errorf("invalid struct tag %s: %w", field.Tag.Value, err)
	}
	tag := reflect.StructTag(raw).Get("json")
	if tag == "" {
		return "", false, false, nil
	}
	parts := strings.Split(tag, ",")
	name = parts[0]
	if name == "-" && len(parts) == 1 {
		return "", false, true, nil
	}
	for _, option := range parts[1:] {
		switch strings.TrimSpace(option) {
		case "omitempty", "omitzero":
			omitEmpty = true
		}
	}
	return name, omitEmpty, false, nil
}
