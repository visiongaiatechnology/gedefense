// STATUS: DIAMANT VGT SUPREME
//
// AST helpers shared by route and status extraction: auth wrapper and
// handler unwrapping, literal/expression rendering, auth method scanning and
// struct type resolution.

package main

import (
	"fmt"
	"go/ast"
	"go/token"
	"sort"
	"strconv"
	"strings"
)

// apiContractAuthCallee reports whether the handler expression is wrapped by
// "<receiver>.auth(...)". Inert handler conversions may wrap the auth call; no
// other middleware is accepted as the auth gate.
func apiContractAuthCallee(expr ast.Expr) (string, bool, error) {
	expr = apiContractUnwrapHandlerConversions(expr)
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return "", false, nil
	}
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != "auth" {
		return "", false, nil
	}
	receiver := apiContractExprText(selector.X)
	if receiver == "" || receiver == "?" {
		return "", false, fmt.Errorf("auth wrapper receiver cannot be resolved statically (%s)", apiContractExprText(selector.X))
	}
	if len(call.Args) != 1 {
		return "", false, fmt.Errorf("auth wrapper call takes %d arguments, want exactly 1 handler", len(call.Args))
	}
	return receiver + ".auth", true, nil
}

// apiContractHandlerLeafName unwraps auth, requireRole and inert handler
// conversions to the name of the function that actually serves the request.
func apiContractHandlerLeafName(expr ast.Expr) string {
	expr = apiContractUnwrapHandlerConversions(expr)
	switch e := expr.(type) {
	case *ast.SelectorExpr:
		return e.Sel.Name
	case *ast.Ident:
		return e.Name
	case *ast.CallExpr:
		selector, ok := e.Fun.(*ast.SelectorExpr)
		if !ok {
			return ""
		}
		switch selector.Sel.Name {
		case "auth":
			if len(e.Args) == 1 {
				return apiContractHandlerLeafName(e.Args[0])
			}
		case "requireRole":
			if len(e.Args) == 2 {
				return apiContractHandlerLeafName(e.Args[1])
			}
		}
	}
	return ""
}

// apiContractUnwrapHandlerConversions peels only inert conversions such as
// http.HandlerFunc(s.auth(...)); it never unwraps a middleware call.
func apiContractUnwrapHandlerConversions(expr ast.Expr) ast.Expr {
	for {
		expr = apiContractUnparen(expr)
		call, ok := expr.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 || !apiContractIsHandlerConversion(call.Fun) {
			return expr
		}
		expr = call.Args[0]
	}
}

func apiContractIsHandlerConversion(fun ast.Expr) bool {
	switch f := fun.(type) {
	case *ast.Ident:
		return f.Name == "HandlerFunc" || f.Name == "Handler"
	case *ast.SelectorExpr:
		if f.Sel.Name != "HandlerFunc" && f.Sel.Name != "Handler" {
			return false
		}
		// Only the net/http conversion is inert. A method with the same name
		// could add behaviour and must not be mistaken for a conversion.
		// Import aliases are not resolved; "http" is the repository convention.
		id, ok := f.X.(*ast.Ident)
		return ok && id.Name == "http"
	}
	return false
}

// apiContractScanAuthMethods collects every function literally named "auth" in
// the non-test sources. The contract expects exactly one: the APIServer method.
func apiContractScanAuthMethods(module *apiContractModule) []apiContractAuthMethod {
	var methods []apiContractAuthMethod
	for _, file := range module.Files {
		for _, decl := range file.AST.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name.Name != "auth" {
				continue
			}
			pos := module.Fset.Position(fn.Pos())
			method := apiContractAuthMethod{
				Position:    fmt.Sprintf("%s:%d", file.Path, pos.Line),
				HasReceiver: fn.Recv != nil && len(fn.Recv.List) > 0,
			}
			method.ParamTypes = apiContractFieldTypes(fn.Type.Params)
			method.ResultTypes = apiContractFieldTypes(fn.Type.Results)
			methods = append(methods, method)
		}
	}
	sort.SliceStable(methods, func(i, j int) bool { return methods[i].Position < methods[j].Position })
	return methods
}

func apiContractFieldTypes(list *ast.FieldList) []string {
	if list == nil {
		return nil
	}
	var types []string
	for _, field := range list.List {
		count := len(field.Names)
		if count == 0 {
			count = 1
		}
		text := apiContractExprText(field.Type)
		for i := 0; i < count; i++ {
			types = append(types, text)
		}
	}
	return types
}

func apiContractUnparen(expr ast.Expr) ast.Expr {
	for {
		paren, ok := expr.(*ast.ParenExpr)
		if !ok {
			return expr
		}
		expr = paren.X
	}
}

// apiContractStringLiteral folds a string literal or a concatenation of string
// literals. Anything else is unresolvable and makes the extractor fail closed.
func apiContractStringLiteral(expr ast.Expr) (string, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		value, err := strconv.Unquote(e.Value)
		if err != nil {
			return "", false
		}
		return value, true
	case *ast.ParenExpr:
		return apiContractStringLiteral(e.X)
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		left, ok := apiContractStringLiteral(e.X)
		if !ok {
			return "", false
		}
		right, ok := apiContractStringLiteral(e.Y)
		if !ok {
			return "", false
		}
		return left + right, true
	}
	return "", false
}

func apiContractExprText(expr ast.Expr) string {
	switch e := expr.(type) {
	case nil:
		return ""
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		left := apiContractExprText(e.X)
		if left == "" {
			return ""
		}
		return left + "." + e.Sel.Name
	case *ast.ParenExpr:
		return apiContractExprText(e.X)
	case *ast.StarExpr:
		return "*" + apiContractExprText(e.X)
	case *ast.BasicLit:
		return e.Value
	case *ast.IndexExpr:
		return apiContractExprText(e.X) + "[" + apiContractExprText(e.Index) + "]"
	case *ast.IndexListExpr:
		parts := make([]string, 0, len(e.Indices))
		for _, index := range e.Indices {
			parts = append(parts, apiContractExprText(index))
		}
		return apiContractExprText(e.X) + "[" + strings.Join(parts, ", ") + "]"
	default:
		return "?"
	}
}

func apiContractCalleeLeafName(fun ast.Expr) string {
	switch f := apiContractUnparen(fun).(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	case *ast.IndexExpr:
		return apiContractCalleeLeafName(f.X)
	case *ast.IndexListExpr:
		return apiContractCalleeLeafName(f.X)
	}
	return ""
}

// apiContractNamedType extracts the base type name of a (possibly pointer)
// type expression. It is used for embedded fields and method receivers.
func apiContractNamedType(expr ast.Expr) (name string, pointer bool, ok bool) {
	expr = apiContractUnparen(expr)
	if star, isStar := expr.(*ast.StarExpr); isStar {
		pointer = true
		expr = apiContractUnparen(star.X)
	}
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name, pointer, true
	case *ast.SelectorExpr:
		return e.Sel.Name, pointer, true
	case *ast.IndexExpr:
		if base, _, baseOK := apiContractNamedType(e.X); baseOK {
			return base, pointer, true
		}
	case *ast.IndexListExpr:
		if base, _, baseOK := apiContractNamedType(e.X); baseOK {
			return base, pointer, true
		}
	}
	return "", false, false
}

// apiContractResolveStruct resolves a struct type by name, preferring the
// package directory of the status handler and falling back to a module-wide
// unique name (this keeps working when the handler and its DTO live in a
// different internal package).
func apiContractResolveStruct(module *apiContractModule, pkgDir, typeName string) (*ast.StructType, error) {
	type match struct {
		file *apiContractFile
		spec *ast.TypeSpec
	}
	var sameDir, all []match
	for i := range module.Files {
		file := &module.Files[i]
		for _, decl := range file.AST.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.TYPE {
				continue
			}
			for _, spec := range gen.Specs {
				typeSpec, ok := spec.(*ast.TypeSpec)
				if !ok || typeSpec.Name.Name != typeName {
					continue
				}
				m := match{file: file, spec: typeSpec}
				all = append(all, m)
				if file.Dir == pkgDir {
					sameDir = append(sameDir, m)
				}
			}
		}
	}
	chosen := sameDir
	if len(chosen) == 0 {
		chosen = all
	}
	if len(chosen) == 0 {
		return nil, fmt.Errorf("type %s not found in the scanned sources", typeName)
	}
	if len(chosen) > 1 {
		return nil, fmt.Errorf("type %s is ambiguous across packages (%d declarations)", typeName, len(chosen))
	}
	typeSpec := chosen[0].spec
	switch t := typeSpec.Type.(type) {
	case *ast.StructType:
		return t, nil
	case *ast.Ident:
		return apiContractResolveStruct(module, chosen[0].file.Dir, t.Name)
	case *ast.ParenExpr:
		if id, ok := apiContractUnparen(t).(*ast.Ident); ok {
			return apiContractResolveStruct(module, chosen[0].file.Dir, id.Name)
		}
	}
	return nil, fmt.Errorf("type %s is not a struct (underlying %s)", typeName, apiContractExprText(typeSpec.Type))
}

func apiContractTypeHasMethod(module *apiContractModule, typeName, methodName string) bool {
	for i := range module.Files {
		for _, decl := range module.Files[i].AST.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv == nil || fn.Name.Name != methodName {
				continue
			}
			if apiContractReceiverTypeName(fn.Recv) == typeName {
				return true
			}
		}
	}
	return false
}

func apiContractReceiverTypeName(recv *ast.FieldList) string {
	if recv == nil || len(recv.List) == 0 {
		return ""
	}
	name, _, ok := apiContractNamedType(recv.List[0].Type)
	if !ok {
		return ""
	}
	return name
}
