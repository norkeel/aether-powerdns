package pqtlsguard

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// mlkemOptOut is the GODEBUG setting that drops X25519MLKEM768 from the
// default key exchanges.
var mlkemOptOut = []byte("tlsmlkem=0")

// tlsVersions holds crypto/tls's version constants, so that MaxVersion is
// judged by value. Without TLS 1.3 there is no ML-KEM key exchange at all.
var tlsVersions = map[string]uint64{
	"VersionSSL30": 0x0300, "VersionTLS10": 0x0301, "VersionTLS11": 0x0302,
	"VersionTLS12": 0x0303, "VersionTLS13": 0x0304,
}

// mlkemGroup is the post-quantum hybrid CurveID a CurvePreferences list must
// hold. SecP256r1MLKEM768 and SecP384r1MLKEM1024 do not count: a list only
// filters the default groups, and those two leave the defaults under
// tlssecpmlkem=0 or any pre-1.26 default, which this guard does not ban, so
// a list holding only those and classical curves can end up classical.
const mlkemGroup = "X25519MLKEM768"

// fipsOnlyImport is the BoringCrypto package whose import restricts
// crypto/tls to P-256, P-384 and P-521, dropping every ML-KEM group.
const fipsOnlyImport = "crypto/tls/fipsonly"

// intTypes are the conversions version looks through, as in uint16(x).
var intTypes = map[string]bool{
	"int": true, "int32": true, "int64": true,
	"uint": true, "uint16": true, "uint32": true, "uint64": true,
}

// oldDefaultRe finds "default=go1.N" in //go:debug lines and godebug
// directives. Any N below 24 rolls every GODEBUG default back to that release,
// tlsmlkem=0 included, without naming tlsmlkem.
var oldDefaultRe = regexp.MustCompile(`\bdefault=go1\.(\d+)\b`)

// tls13 is tls.VersionTLS13's wire value.
const tls13 = 0x0304

// sniffSize is how much of a file is checked for NUL bytes to tell binaries,
// which the source scan skips, from text of any size.
const sniffSize = 8000

// TestDefaultHandshakeUsesMLKEM asks crypto/tls itself, so it covers
// everything that sets this module's GODEBUG defaults: go.mod's go line, its
// godebug directives, and the GODEBUG environment CI runs with.
func TestDefaultHandshakeUsesMLKEM(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"guard.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	server := tls.Server(serverConn, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	})
	go server.Handshake() //nolint:errcheck // the client side reports failures
	client := tls.Client(clientConn, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: "guard.test"})
	if err := client.Handshake(); err != nil {
		t.Fatal(err)
	}
	if got := client.ConnectionState().CurveID; got != tls.X25519MLKEM768 {
		t.Fatalf("default TLS key exchange is %v, want X25519MLKEM768: check go.mod's go line (1.24+), its godebug directives and GODEBUG for tlsmlkem=0", got)
	}
}

// TestSourceKeepsMLKEM scans the module for opt-outs the handshake test
// cannot see: //go:debug lines in main packages (tlsmlkem=0 or a pre-1.24
// default=), GODEBUG in Dockerfiles and manifests, imports of
// crypto/tls/fipsonly, and tls.Configs that pin curves without ML-KEM or cap
// the version below TLS 1.3.
func TestSourceKeepsMLKEM(t *testing.T) {
	self, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := self
	for {
		if _, err := os.Stat(filepath.Join(root, "go.mod")); err == nil {
			break
		}
		parent := filepath.Dir(root)
		if parent == root {
			t.Fatal("go.mod not found above the test directory")
		}
		root = parent
	}

	fset := token.NewFileSet()
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) { // removed mid-walk, as editor swap files are
			return nil
		}
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch {
			case path == self: // names the settings it bans
				return filepath.SkipDir
			case d.Name() == ".git", d.Name() == "vendor", d.Name() == "node_modules", d.Name() == "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, ".md") { // prose may name the setting
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			// The go command compiles a symlinked .go file whatever its target
			// is named, so a link to a regular file is scanned under the
			// link's name. Links to directories are not followed.
			if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
				return nil
			}
		} else if !d.Type().IsRegular() {
			return nil
		}
		src, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if bytes.IndexByte(src[:min(len(src), sniffSize)], 0) >= 0 { // binary
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		if bytes.Contains(src, mlkemOptOut) {
			t.Errorf("%s sets GODEBUG %s, which turns off the post-quantum TLS key exchange", rel, mlkemOptOut)
		}
		for _, m := range oldDefaultRe.FindAllSubmatch(src, -1) {
			if minor, err := strconv.Atoi(string(m[1])); err == nil && minor < 24 {
				t.Errorf("%s sets GODEBUG %s, which rolls defaults back to before Go 1.24 and turns off the post-quantum TLS key exchange", rel, m[0])
			}
		}
		isGo := strings.HasSuffix(path, ".go")
		// No byte prefilter: an import path may be spelled with escapes, as in
		// "crypto/tls/fipsonl\x79", which only unquoting sees through.
		if isGo && importsFIPSOnly(fset, rel, src) {
			t.Errorf("%s imports %s, which restricts TLS to non-post-quantum key exchanges", rel, fipsOnlyImport)
		}
		if isGo && !strings.HasSuffix(path, "_test.go") &&
			(bytes.Contains(src, []byte("CurvePreferences")) || bytes.Contains(src, []byte("MaxVersion"))) {
			checkTLSFields(t, fset, rel, src)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// importsFIPSOnly reports whether a Go file imports crypto/tls/fipsonly,
// with its path written as either kind of string literal, escapes included.
// A file that does not parse is judged by the imports read before the error.
func importsFIPSOnly(fset *token.FileSet, rel string, src []byte) bool {
	file, _ := parser.ParseFile(fset, rel, src, parser.ImportsOnly)
	if file == nil {
		return false
	}
	for _, imp := range file.Imports {
		if path, err := strconv.Unquote(imp.Path.Value); err == nil && path == fipsOnlyImport {
			return true
		}
	}
	return false
}

// checkTLSFields flags CurvePreferences without an ML-KEM group and
// MaxVersion below TLS 1.3, in composite literals and assignments alike.
//
// It is a syntax-only scan by design, with no type checking: names resolve to
// a declaration in the same file by name alone, with no scopes. A name (even
// VersionTLS13 or nil) that is also a parameter or receiver, a range
// variable, a multi-value assignment or a narrow-typed var, that is assigned
// to, incremented or has its address taken, whose elements may be written
// (directly, by copy or append, by any call it is given to as an argument,
// receiver or method value but len or cap, or through a name it was copied to
// or from), or that is declared twice with different values, anywhere in the
// file, stays unresolved; copy's source, append's added elements, append to
// a slice whose length is its capacity (curves[:0:0]) and an indexed element
// such as curves[0] are only read, and a selector on a name only ever bound
// to a list of an unnamed type, which has no methods, is another variable's.
// A constant spelled through a crypto/tls import name that is also a local
// somewhere in the file is not trusted, nor are string, len, cap, copy,
// append, the integer conversions and a var's CurveID or integer type where
// the file declares its own at top level or in the same top-level
// declaration (a method or a func type's parameter declares nothing). A
// literal counts as a tls.Config by its written type (or its enclosing slice
// or map's, when elided); a write to x.F is matched by field name only, and
// counts as a tls.Config field when the file imports crypto/tls (even
// blank) or x is a TLSConfig or TLSClientConfig field or a name one was
// copied, dereferenced or cloned to, directly or through other names. There,
// writes the guard cannot evaluate (op=, x.F++, &x.F, range, passing
// x.CurvePreferences to a call as above, or sharing it with a name whose
// elements are then written) fail; elsewhere, as in an API type's generated
// deep copy, they pass. Element writes (x.CurvePreferences[0] = v, ++ or
// &x.CurvePreferences[0]), copy into x.CurvePreferences and append to a
// slice of it fail in any file, unless they write a string literal. A
// []string literal, or one holding a string literal, is never a curve list,
// and a string literal or a pointer (&v) is never a version. A list stored
// in a struct or container, or returned from a function, may still have its
// elements rewritten unseen. That is enough to catch an opt-out written in a
// normal way; the handshake test and code review cover the rest.
func checkTLSFields(t *testing.T, fset *token.FileSet, rel string, src []byte) {
	t.Helper()
	file, err := parser.ParseFile(fset, rel, src, parser.SkipObjectResolution)
	if err != nil {
		t.Error(err)
		return
	}
	// The names crypto/tls is imported under in this file; "." is a dot import.
	// A blank import names nothing the file could spell a type or constant
	// through, so it is left out of tlsNames, though the file still imports
	// crypto/tls (see tlsField).
	tlsNames := map[string]bool{}
	importsTLS := false
	for _, imp := range file.Imports {
		if path, err := strconv.Unquote(imp.Path.Value); err == nil && path == "crypto/tls" {
			importsTLS = true
			if imp.Name == nil {
				tlsNames["tls"] = true
			} else if imp.Name.Name != "_" {
				tlsNames[imp.Name.Name] = true
			}
		}
	}
	// deref looks through parens and one pointer, as in (*T) or *(T).
	deref := func(e ast.Expr) ast.Expr {
		e = ast.Unparen(e)
		if star, ok := e.(*ast.StarExpr); ok {
			e = ast.Unparen(star.X)
		}
		return e
	}
	// shadows holds, for every name this file declares, where that
	// declaration may be in scope, so that a predeclared name it relies on
	// (string, len, cap, copy, append, uint16) is only trusted where the
	// file leaves it alone: type string = tls.CurveID makes []string a curve
	// list, and a local len may rewrite its argument. A top-level
	// declaration is in scope in the whole file; any other is taken to be in
	// scope throughout the top-level declaration it is written in, since a
	// local of another function, as in copy := cfg.Clone(), cannot shadow
	// the use. One declared in another file of the package is not seen. A
	// method's name, reached only through a selector, and the parameter
	// names of a func type or interface method, as in type hook func(copy
	// []byte), declare nothing in scope and so are left out.
	type span struct{ from, to token.Pos }
	shadows := map[string][]span{}
	for _, decl := range file.Decls {
		local := span{decl.Pos(), decl.End()}
		top := map[ast.Node]bool{decl: true}
		if gen, ok := decl.(*ast.GenDecl); ok {
			for _, spec := range gen.Specs {
				top[spec] = true
			}
		}
		ast.Inspect(decl, func(n ast.Node) bool {
			// names are what n declares, in scope in the whole file when n
			// is a top-level declaration; locals and the lists' names are
			// scoped to decl.
			var names, locals []*ast.Ident
			var lists []*ast.FieldList
			switch n := n.(type) {
			case *ast.TypeSpec:
				names, lists = []*ast.Ident{n.Name}, []*ast.FieldList{n.TypeParams}
			case *ast.FuncDecl:
				if n.Recv == nil {
					names = []*ast.Ident{n.Name}
				} else if len(n.Recv.List) > 0 {
					// A generic receiver's type parameters, as in func (l
					// List[T]) m().
					switch typ := deref(n.Recv.List[0].Type).(type) {
					case *ast.IndexExpr:
						if id, ok := typ.Index.(*ast.Ident); ok {
							locals = append(locals, id)
						}
					case *ast.IndexListExpr:
						for _, e := range typ.Indices {
							if id, ok := e.(*ast.Ident); ok {
								locals = append(locals, id)
							}
						}
					}
				}
				lists = []*ast.FieldList{n.Recv, n.Type.TypeParams, n.Type.Params, n.Type.Results}
			case *ast.FuncLit:
				lists = []*ast.FieldList{n.Type.Params, n.Type.Results}
			case *ast.ValueSpec:
				names = n.Names
			case *ast.AssignStmt:
				if n.Tok == token.DEFINE {
					for _, lhs := range n.Lhs {
						if id, ok := lhs.(*ast.Ident); ok {
							locals = append(locals, id)
						}
					}
				}
			case *ast.RangeStmt:
				if n.Tok == token.DEFINE {
					for _, e := range []ast.Expr{n.Key, n.Value} {
						if id, ok := e.(*ast.Ident); ok {
							locals = append(locals, id)
						}
					}
				}
			}
			for _, list := range lists {
				if list != nil {
					for _, f := range list.List {
						locals = append(locals, f.Names...)
					}
				}
			}
			scope := local
			if top[n] {
				scope = span{file.FileStart, file.FileEnd}
			}
			for _, id := range names {
				shadows[id.Name] = append(shadows[id.Name], scope)
			}
			for _, id := range locals {
				shadows[id.Name] = append(shadows[id.Name], local)
			}
			return true
		})
	}
	// shadowed reports whether id may name a declaration of this file's
	// rather than the predeclared one.
	shadowed := func(id *ast.Ident) bool {
		for _, s := range shadows[id.Name] {
			if s.from <= id.Pos() && id.Pos() < s.to {
				return true
			}
		}
		return false
	}
	// declSpan returns the span of the top-level declaration pos is in, where
	// a local declared at pos is in scope.
	declSpan := func(pos token.Pos) span {
		i, found := slices.BinarySearchFunc(file.Decls, pos, func(d ast.Decl, p token.Pos) int {
			switch {
			case d.End() <= p:
				return -1
			case p < d.Pos():
				return 1
			}
			return 0
		})
		if !found {
			return span{file.FileStart, file.FileEnd}
		}
		return span{file.Decls[i].Pos(), file.Decls[i].End()}
	}
	// pkgValues holds the values of package-level vars and consts, which are
	// in scope in the whole file.
	pkgValues := map[ast.Expr]bool{}
	for _, decl := range file.Decls {
		if gen, ok := decl.(*ast.GenDecl); ok {
			for _, spec := range gen.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					for _, v := range vs.Values {
						pkgValues[ast.Unparen(v)] = true
					}
				}
			}
		}
	}
	// builtin reports whether e names the predeclared function or type name,
	// not a declaration of this file's.
	builtin := func(e ast.Expr, names ...string) (string, bool) {
		id, ok := ast.Unparen(e).(*ast.Ident)
		if !ok || !slices.Contains(names, id.Name) || shadowed(id) {
			return "", false
		}
		return id.Name, true
	}
	// isTLSConfig reports whether a written type is tls.Config or *tls.Config.
	isTLSConfig := func(typ ast.Expr) bool {
		switch typ := deref(typ).(type) {
		case *ast.SelectorExpr:
			pkg, ok := typ.X.(*ast.Ident)
			return ok && tlsNames[pkg.Name] && typ.Sel.Name == "Config"
		case *ast.Ident:
			return tlsNames["."] && typ.Name == "Config"
		}
		return false
	}
	// Consts and vars declared in this file (var, const and :=), so that
	// "MaxVersion: maxTLS" is judged by what maxTLS holds, not by its name.
	decls := map[string]ast.Expr{}
	// Names the guard cannot judge stay unresolved, wherever else in the file
	// they are declared: parameters, results and receivers, range variables,
	// multi-value and narrow-typed declarations, names written after their
	// declaration, and names declared twice with different values.
	unresolvable := map[string]bool{}
	tf := fset.File(file.Pos())
	// text is an expression's source, to tell repeated declarations apart.
	text := func(e ast.Expr) []byte {
		return src[tf.Offset(e.Pos()):tf.Offset(e.End())]
	}
	// declared holds every value a name is declared with, in file order:
	// decls keeps only the last, and a name declared alike in two functions
	// is judged by the declaration in scope where it is used (see check).
	declared := map[string][]ast.Expr{}
	// declare records what name holds. Without scopes the guard cannot tell
	// which of two declarations with different values (in two functions,
	// say) a use refers to, so such a name stays unresolved.
	declare := func(name string, value ast.Expr) {
		if prev, ok := decls[name]; ok && !unresolvable[name] && !bytes.Equal(text(prev), text(value)) {
			unresolvable[name] = true
		}
		decls[name] = value
		declared[name] = append(declared[name], value)
	}
	// params leaves parameter, result and receiver names unresolved.
	params := func(list *ast.FieldList) {
		if list == nil {
			return
		}
		for _, field := range list.List {
			for _, name := range field.Names {
				unresolvable[name.Name] = true
			}
		}
	}
	// target returns the name an expression writes to, looking through parens,
	// indexing, slicing and dereference, as in curves[0], curves[:1][0] or
	// (*p)[0]; elem is true when only its elements are written.
	target := func(e ast.Expr) (id *ast.Ident, elem bool) {
		for {
			switch x := ast.Unparen(e).(type) {
			case *ast.IndexExpr:
				e, elem = x.X, true
			case *ast.SliceExpr:
				e, elem = x.X, true
			case *ast.StarExpr:
				e, elem = x.X, true
			case *ast.Ident:
				return x, elem
			default:
				return nil, elem
			}
		}
	}
	// elemWritten holds the names whose elements are written (curves[0] = x,
	// copy(curves, x), append(curves[:0], x)). A slice shares its elements
	// with every name it was copied from, as recorded in aliasOf, so once the
	// walk below is done those are left unresolved too.
	elemWritten := map[string]bool{}
	aliasOf := map[string][]string{}
	// fieldAlias holds the names that share a CurvePreferences field's
	// elements, and passed the names given to a call that may rewrite them.
	fieldAlias := map[string][]*ast.SelectorExpr{}
	passed := map[string]bool{}
	// tlsCfgNames holds the names a TLSConfig or TLSClientConfig field was
	// copied or cloned to, directly or through other names (tlsCopies), as
	// in cfg := srv.TLSConfig, c := cfg, c := *cfg, p := &c or cfg :=
	// srv.TLSConfig.Clone(), so that cfg.MaxVersion = v is judged as a
	// tls.Config field too. A pointer to the field, as in an API type's
	// generated deep copy's in, out := &in.TLSConfig, &out.TLSConfig, is not
	// one, nor is what a call merely given one returns, as in o :=
	// toOpts(spec.TLSConfig).
	tlsCfgNames := map[string]bool{}
	tlsCopies := map[string][]string{}
	var tlsCopy func(name string, value ast.Expr)
	tlsCopy = func(name string, value ast.Expr) {
		switch x := ast.Unparen(value).(type) {
		case *ast.StarExpr:
			tlsCopy(name, x.X)
		case *ast.UnaryExpr: // p := &cfg, but not &in.TLSConfig (see above)
			if _, isField := ast.Unparen(x.X).(*ast.SelectorExpr); x.Op == token.AND && !isField {
				tlsCopy(name, x.X)
			}
		case *ast.CallExpr:
			if fn, ok := ast.Unparen(x.Fun).(*ast.SelectorExpr); ok && fn.Sel.Name == "Clone" && len(x.Args) == 0 {
				tlsCopy(name, fn.X)
			}
		case *ast.Ident:
			tlsCopies[name] = append(tlsCopies[name], x.Name)
		case *ast.SelectorExpr:
			if x.Sel.Name == "TLSConfig" || x.Sel.Name == "TLSClientConfig" {
				tlsCfgNames[name] = true
			}
		}
	}
	// selected holds the names a selector is taken on, as in curves.pin() or
	// f := curves.pin, and methods the names that may hold a named type's
	// value and so have methods: a list of an unnamed type, as in c :=
	// []tls.CurveID{...} or c := cfg.CurvePreferences, has none, so a
	// selector on such a name, as in c.Name, is another variable's (there
	// are no scopes) and does not give the list to a method. A name whose
	// type the guard does not see (a parameter, result or receiver of a
	// named type, a range variable, one of several names a single value is
	// unpacked into) may have methods, and once assigned a value one to one
	// where it is in scope (opaque and assigned), as in l =
	// cfg.CurvePreferences, may give the list to one, as in l.pin(). An
	// assignment in another function is another variable's, and one such as
	// l, err = f() gives l nothing the guard tracks as a list.
	selected := map[string]bool{}
	methods := map[string]bool{}
	opaque := map[string][]span{}
	assigned := map[string][]token.Pos{}
	// markOpaque records that name's type is not seen where a declaration
	// at pos is in scope.
	markOpaque := func(name string, pos token.Pos) {
		opaque[name] = append(opaque[name], declSpan(pos))
	}
	// opaqueParams marks the names in a parameter, result or receiver list
	// whose written type is a named one, as in l curveList or l L[T].
	// Pointer, list, map, func and other unnamed types cannot be given a
	// CurvePreferences field or have no methods of their own.
	opaqueParams := func(list *ast.FieldList) {
		if list == nil {
			return
		}
		for _, f := range list.List {
			switch f.Type.(type) {
			case *ast.Ident, *ast.SelectorExpr, *ast.IndexExpr, *ast.IndexListExpr:
				for _, name := range f.Names {
					markOpaque(name.Name, list.Pos())
				}
			}
		}
	}
	// unnamed reports whether value is a list of an unnamed type: a []T or
	// [N]T literal or a CurvePreferences field, sliced or not.
	unnamed := func(value ast.Expr) bool {
		for {
			switch x := ast.Unparen(value).(type) {
			case *ast.SliceExpr:
				value = x.X
			case *ast.CompositeLit:
				_, ok := x.Type.(*ast.ArrayType)
				return ok
			case *ast.SelectorExpr:
				return x.Sel.Name == "CurvePreferences"
			default:
				return false
			}
		}
	}
	// fresh reports whether e is a full slice expression whose length is its
	// capacity, as in curves[:0:0] or s[:n:n]: append to it never writes e's
	// elements, since any element it adds goes into a new array.
	fresh := func(e ast.Expr) bool {
		s, ok := ast.Unparen(e).(*ast.SliceExpr)
		return ok && s.Slice3 && s.High != nil && s.Max != nil && bytes.Equal(text(s.High), text(s.Max))
	}
	// sharesFresh reports whether append to a fresh slice may return that
	// slice itself, still sharing s's elements: append(s[:n:n]) and
	// append(s[:n:n], xs...) with xs empty add nothing. A slice of no
	// capacity, as in s[:0:0], reaches none of s's elements either way, and
	// a list literal with elements, as in xs = []T{v}, is never empty.
	sharesFresh := func(call *ast.CallExpr) bool {
		if len(call.Args) == 0 || !fresh(call.Args[0]) {
			return false
		}
		if lit, ok := ast.Unparen(ast.Unparen(call.Args[0]).(*ast.SliceExpr).Max).(*ast.BasicLit); ok && lit.Value == "0" {
			return false
		}
		switch {
		case len(call.Args) == 1:
			return true
		case !call.Ellipsis.IsValid():
			return false
		}
		lit, isLit := ast.Unparen(call.Args[len(call.Args)-1]).(*ast.CompositeLit)
		return !isLit || len(lit.Elts) == 0
	}
	// writable returns the arguments whose elements a call may rewrite: none
	// for len and cap or for append to a fresh slice, the first for copy and
	// append (copy's source and append's added elements are only read), and
	// every one for any other call, the builtins' names included where this
	// file declares its own. An indexed element, as in f(curves[0]), is
	// passed by value and so is left out.
	writable := func(call *ast.CallExpr) []ast.Expr {
		args := call.Args
		if name, ok := builtin(call.Fun, "len", "cap", "copy", "append"); ok {
			switch name {
			case "len", "cap":
				return nil
			case "copy", "append":
				if name == "append" && len(args) > 0 && fresh(args[0]) {
					return nil
				}
				args = args[:min(len(args), 1)]
			}
		}
		var out []ast.Expr
		for _, arg := range args {
			if _, ok := ast.Unparen(arg).(*ast.IndexExpr); !ok {
				out = append(out, arg)
			}
		}
		return out
	}
	// alias records that name may share the elements of value, as in
	// alias := curves, alias = curves[1:], p := &curves, c := *p,
	// c := box.([]tls.CurveID), b := T(curves) or c := append(curves[:n:n],
	// xs...) (see sharesFresh).
	var alias func(name string, value ast.Expr)
	alias = func(name string, value ast.Expr) {
		switch x := ast.Unparen(value).(type) {
		case *ast.SliceExpr:
			alias(name, x.X)
		case *ast.UnaryExpr: // p := &curves
			alias(name, x.X)
		case *ast.StarExpr: // c := *p
			alias(name, x.X)
		case *ast.TypeAssertExpr: // c := box.([]tls.CurveID)
			alias(name, x.X)
		case *ast.CallExpr: // a conversion, []tls.CurveID(curves), or a call that may return its argument
			if _, ok := builtin(x.Fun, "append"); ok && sharesFresh(x) {
				alias(name, x.Args[0])
			}
			for _, arg := range writable(x) {
				alias(name, arg)
			}
		case *ast.Ident:
			aliasOf[name] = append(aliasOf[name], x.Name)
		case *ast.SelectorExpr: // c := cfg.CurvePreferences
			if x.Sel.Name == "CurvePreferences" {
				fieldAlias[name] = append(fieldAlias[name], x)
			}
		}
	}
	// written leaves a name unresolved once it, or an element of it, is
	// written after its declaration; elems says the call writes elements
	// even when e is the bare name, as copy(curves, x) does.
	written := func(e ast.Expr, elems bool) {
		if id, elem := target(e); id != nil {
			unresolvable[id.Name] = true
			if elem || elems {
				elemWritten[id.Name] = true
			}
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.ValueSpec:
			// Only declarations whose type is known to be safe are kept: a
			// narrower or named integer type (uint8, type small uint8) wraps
			// differently from the uint16 arithmetic below, so such names stay
			// unresolved. Curve lists and tls.CurveID values are kept.
			// A type of this file's, such as type CurveID uint16 with a
			// pointer method, is not trusted by its name either.
			safe := len(n.Names) == len(n.Values)
			typed := false
			switch typ := n.Type.(type) {
			case nil, *ast.ArrayType:
			case *ast.Ident:
				safe = safe && (intTypes[typ.Name] || typ.Name == "CurveID") && !shadowed(typ)
				typed = true
			case *ast.SelectorExpr:
				safe = safe && typ.Sel.Name == "CurveID"
				typed = true
			default:
				safe = false
				typed = true
			}
			for i, name := range n.Names {
				if typed {
					methods[name.Name] = true
				}
				if len(n.Values) > 0 && len(n.Names) != len(n.Values) { // var a, b = f()
					if pkgValues[ast.Unparen(n.Values[0])] { // a package-level var
						opaque[name.Name] = append(opaque[name.Name], span{file.FileStart, file.FileEnd})
					} else {
						markOpaque(name.Name, n.Pos())
					}
				}
				if len(n.Names) == len(n.Values) {
					if !unnamed(n.Values[i]) {
						methods[name.Name] = true
					}
					alias(name.Name, n.Values[i])
					tlsCopy(name.Name, n.Values[i])
				}
				if safe {
					declare(name.Name, n.Values[i])
				} else {
					unresolvable[name.Name] = true
				}
			}
		case *ast.AssignStmt:
			if len(n.Lhs) == len(n.Rhs) {
				for i, lhs := range n.Lhs {
					if id, ok := ast.Unparen(lhs).(*ast.Ident); ok {
						if !unnamed(n.Rhs[i]) {
							methods[id.Name] = true
						}
						alias(id.Name, n.Rhs[i])
						tlsCopy(id.Name, n.Rhs[i])
					}
				}
			}
			if n.Tok != token.DEFINE {
				for _, lhs := range n.Lhs {
					if id, ok := ast.Unparen(lhs).(*ast.Ident); ok && n.Tok == token.ASSIGN && len(n.Lhs) == len(n.Rhs) {
						assigned[id.Name] = append(assigned[id.Name], n.Pos())
					}
					written(lhs, false)
				}
				break
			}
			for i, lhs := range n.Lhs {
				if id, ok := lhs.(*ast.Ident); ok {
					if len(n.Lhs) == len(n.Rhs) {
						declare(id.Name, n.Rhs[i])
					} else {
						unresolvable[id.Name] = true
						markOpaque(id.Name, n.Pos()) // l, ok := m[k]
					}
				}
			}
		case *ast.IncDecStmt:
			written(n.X, false)
		case *ast.UnaryExpr:
			if n.Op == token.AND { // may be written through the pointer
				written(n.X, false)
			}
		case *ast.CallExpr:
			// copy writes its first argument's elements, and append may write
			// into its first argument's backing array, unless it is fresh.
			if fn, ok := n.Fun.(*ast.Ident); ok && (fn.Name == "copy" || fn.Name == "append") && len(n.Args) > 0 &&
				!(fn.Name == "append" && fresh(n.Args[0])) {
				written(n.Args[0], true)
			}
			for _, arg := range writable(n) {
				if id, _ := target(arg); id != nil {
					passed[id.Name] = true
				}
			}
		case *ast.SelectorExpr:
			// A method's receiver is given to the method, as in curves.pin()
			// on a named list type, or bound for a later call by a method
			// value, as in f := curves.pin or sync.OnceFunc(curves.pin).
			// Only a name that may have methods counts; see selected.
			if _, isElem := ast.Unparen(n.X).(*ast.IndexExpr); !isElem {
				if id, _ := target(n.X); id != nil {
					selected[id.Name] = true
				}
			}
		case *ast.RangeStmt:
			written(n.Key, false)
			written(n.Value, false)
			if n.Tok == token.DEFINE {
				for _, e := range []ast.Expr{n.Key, n.Value} {
					if id, ok := e.(*ast.Ident); ok {
						markOpaque(id.Name, n.Pos())
					}
				}
			}
		case *ast.FuncDecl:
			params(n.Recv)
			opaqueParams(n.Recv)
		case *ast.FuncType:
			params(n.Params)
			params(n.Results)
			opaqueParams(n.Params)
			opaqueParams(n.Results)
		}
		return true
	})
	for name, spans := range opaque {
		if slices.ContainsFunc(assigned[name], func(pos token.Pos) bool {
			return slices.ContainsFunc(spans, func(s span) bool { return s.from <= pos && pos < s.to })
		}) {
			methods[name] = true
		}
	}
	for name := range selected {
		if methods[name] {
			passed[name] = true
		}
	}
	// A name copied from one that holds a tls.Config holds it too, as in c
	// := cfg after cfg := srv.TLSConfig, whichever comes first in the file.
	for grew := true; grew; {
		grew = false
		for name, froms := range tlsCopies {
			if !tlsCfgNames[name] && slices.ContainsFunc(froms, func(from string) bool { return tlsCfgNames[from] }) {
				tlsCfgNames[name] = true
				grew = true
			}
		}
	}
	// tlsField reports whether a write to x.F is judged as a tls.Config
	// field: in a file that imports crypto/tls, even blank or where a local
	// shadows the package name, and anywhere through a TLSConfig or TLSClientConfig
	// field, as in srv.TLSConfig.MaxVersion = v or (*srv.TLSConfig).MaxVersion
	// = v on an http.Server, or through a name one was copied or cloned to
	// (see tlsCfgNames). Elsewhere x
	// may be an unrelated type, such as an API type with a MaxVersion or
	// CurvePreferences field and its generated deep copy, so a MaxVersion
	// fails there only when it is a known pre-1.3 version, and writes the
	// guard cannot evaluate pass, except in-place list writes (see
	// fieldWritten); a CurvePreferences set to anything but nil or a list
	// literal with ML-KEM (or of strings, or holding a string) still fails
	// everywhere.
	tlsField := func(sel *ast.SelectorExpr) bool {
		var parent string
		switch x := deref(sel.X).(type) {
		case *ast.SelectorExpr:
			parent = x.Sel.Name
		case *ast.Ident:
			if tlsCfgNames[x.Name] {
				return true
			}
			parent = x.Name
		}
		return importsTLS || parent == "TLSConfig" || parent == "TLSClientConfig"
	}
	// constNames are the import names a constant may be spelled through. A
	// local that shadows one somewhere in the file (tls := v, or a parameter
	// named tls) could stand in for tls.X25519MLKEM768 or tls.VersionTLS13,
	// so constants spelled through it are not trusted. Types still are:
	// tls.Config names a type only where tls is the package, so a literal of
	// it is still judged as a tls.Config and an untrusted value in it fails.
	constNames := maps.Clone(tlsNames)
	shadowNote := ""
	for name := range constNames {
		if _, ok := decls[name]; ok || unresolvable[name] {
			delete(constNames, name)
			shadowNote = " (note: crypto/tls's name is also declared as a local in this file, so the guard does not trust constants spelled through it; rename the local)"
		}
	}
	// listLike reports whether name may hold a curve list's elements: a list
	// literal, a CurvePreferences field, or a name copied from either.
	listLike := func(name string) bool {
		seen := map[string]bool{}
		for queue := []string{name}; len(queue) > 0; queue = queue[1:] {
			n := queue[0]
			if seen[n] {
				continue
			}
			seen[n] = true
			if _, ok := ast.Unparen(decls[n]).(*ast.CompositeLit); ok || len(fieldAlias[n]) > 0 {
				return true
			}
			queue = append(queue, aliasOf[n]...)
		}
		return false
	}
	// A list given to a call, directly or through a name copied from it, may
	// have its elements rewritten there.
	for name := range passed {
		if listLike(name) {
			elemWritten[name] = true
			unresolvable[name] = true
		}
	}
	// Only a list shares its elements: nil, or a version, given to the call a
	// written list came from, as in b := append([]byte(nil), src...), is
	// left alone. A name that is not listLike has nothing listLike upstream.
	for queue := slices.Collect(maps.Keys(elemWritten)); len(queue) > 0; queue = queue[1:] {
		for _, from := range aliasOf[queue[0]] {
			if !elemWritten[from] && listLike(from) {
				elemWritten[from] = true
				unresolvable[from] = true
				queue = append(queue, from)
			}
		}
	}
	// errorf reports each distinct error once: a write may be seen twice, as
	// in cfg.CurvePreferences = slices.Delete(cfg.CurvePreferences, 0, 1),
	// both an assignment and a call given the field.
	reported := map[string]bool{}
	errorf := func(format string, args ...any) {
		t.Helper()
		if msg := fmt.Sprintf(format, args...); !reported[msg] {
			reported[msg] = true
			t.Error(msg)
		}
	}
	// Every place a written name took a CurvePreferences field from, in line
	// order, since a name may be declared in more than one function.
	var shared []int
	for name, sels := range fieldAlias {
		if elemWritten[name] {
			for _, sel := range sels {
				if tlsField(sel) {
					shared = append(shared, fset.Position(sel.Pos()).Line)
				}
			}
		}
	}
	slices.Sort(shared)
	for _, line := range slices.Compact(shared) {
		errorf("%s:%d: CurvePreferences is shared with a name whose elements are written, so the guard cannot check it for an ML-KEM group", rel, line)
	}
	resolve := func(value ast.Expr) ast.Expr {
		for range 8 { // bounded: a const may name another const
			id, ok := ast.Unparen(value).(*ast.Ident)
			if ok && unresolvable[id.Name] {
				// Not judged by its spelling either: a local VersionTLS13 or
				// nil may hold anything.
				return &ast.BadExpr{From: id.Pos(), To: id.End()}
			}
			if !ok || decls[id.Name] == nil {
				break
			}
			value = decls[id.Name]
		}
		return ast.Unparen(value)
	}
	// constName returns the name of a constant reference, tls.X or a
	// dot-imported X, for the tables above. Anything else, such as other.X,
	// tls.X where tls is also a local, or an X declared in another file of the
	// package, may hold any value and gets "".
	constName := func(e ast.Expr) string {
		switch e := e.(type) {
		case *ast.SelectorExpr:
			if pkg, ok := e.X.(*ast.Ident); ok && constNames[pkg.Name] {
				return e.Sel.Name
			}
		case *ast.Ident:
			if constNames["."] {
				return e.Name
			}
		}
		return ""
	}
	// hasMLKEM reports whether a curve list literal holds an ML-KEM group,
	// judging each element (keyed ones too) by its resolved value.
	hasMLKEM := func(lit *ast.CompositeLit) bool {
		for _, elt := range lit.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				elt = kv.Value
			}
			if constName(resolve(elt)) == mlkemGroup {
				return true
			}
		}
		return false
	}
	// version evaluates a TLS version expression built from integer literals,
	// tls.Version* constants, + - |, unary + and integer conversions, wrapped
	// to uint16 as MaxVersion is. ok is false for anything else, and for a
	// chain deeper than 16 steps (a name defined in terms of itself).
	var version func(e ast.Expr, depth int) (v uint64, ok bool)
	version = func(e ast.Expr, depth int) (uint64, bool) {
		if depth > 16 {
			return 0, false
		}
		e = resolve(e)
		switch e := e.(type) {
		case *ast.BasicLit:
			v, err := strconv.ParseUint(e.Value, 0, 64)
			return v & 0xffff, e.Kind == token.INT && err == nil
		case *ast.UnaryExpr:
			if e.Op == token.ADD {
				return version(e.X, depth+1)
			}
			return 0, false
		case *ast.CallExpr: // uint16(x) and other integer conversions
			if fn, ok := e.Fun.(*ast.Ident); ok && intTypes[fn.Name] && !shadowed(fn) && len(e.Args) == 1 {
				return version(e.Args[0], depth+1)
			}
			return 0, false
		case *ast.BinaryExpr:
			x, okx := version(e.X, depth+1)
			y, oky := version(e.Y, depth+1)
			switch {
			case !okx || !oky:
			case e.Op == token.ADD:
				return (x + y) & 0xffff, true
			case e.Op == token.SUB:
				return (x - y) & 0xffff, true
			case e.Op == token.OR:
				return x | y, true
			}
			return 0, false
		}
		v, ok := tlsVersions[constName(e)]
		return v, ok
	}
	// isStringLit reports whether e is a string literal, which neither a
	// version nor a CurveID can be, whatever the names around it mean.
	isStringLit := func(e ast.Expr) bool {
		lit, ok := ast.Unparen(e).(*ast.BasicLit)
		return ok && lit.Kind == token.STRING
	}
	// notCurves reports whether a list literal cannot be a curve list: its
	// written type is []string (where the file leaves string alone), or it
	// holds a string literal, as an API type's list of a named string type
	// may.
	notCurves := func(lit *ast.CompositeLit) bool {
		if arr, ok := lit.Type.(*ast.ArrayType); ok {
			if _, ok := builtin(arr.Elt, "string"); ok {
				return true
			}
		}
		for _, elt := range lit.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				elt = kv.Value
			}
			if isStringLit(elt) {
				return true
			}
		}
		return false
	}
	// Errors name the file, line and field only: the value's source text could
	// hold anything, and CI logs are widely readable.
	// inConfig is true for a field of a tls.Config literal, and for x.F = v
	// where tlsField says so; there a MaxVersion the guard cannot
	// evaluate fails, elsewhere the field may belong to an unrelated type and
	// only a known pre-1.3 value fails. A string literal is another type's
	// field everywhere, and so is a pointer, as in tc.MaxVersion = &v on an
	// API type's *string: tls.Config's MaxVersion is a uint16. A name is
	// judged as a pointer only where its declaration may be in scope, in the
	// same top-level declaration or at package level: v := &s.Max in another
	// function is another variable's, and the v written may be a
	// package-level uint16 of another file. A name declared alike in several
	// functions counts where any of those declarations is in scope.
	check := func(field string, value ast.Expr, inConfig bool) {
		if field != "CurvePreferences" && field != "MaxVersion" {
			return
		}
		line := fset.Position(value.Pos()).Line
		use, orig := value.Pos(), value
		value = resolve(value)
		if field == "CurvePreferences" {
			lit, isLit := value.(*ast.CompositeLit)
			id, isIdent := value.(*ast.Ident)
			switch {
			case isIdent && id.Name == "nil":
			case isLit && (len(lit.Elts) == 0 || hasMLKEM(lit)): // empty means the default
			case isLit && notCurves(lit): // another type's field, as in an API type's default
			case isLit:
				errorf("%s:%d: CurvePreferences has no ML-KEM group; leave it unset or include tls.X25519MLKEM768%s", rel, line, shadowNote)
			default:
				errorf("%s:%d: CurvePreferences is not a list literal declared in this file, so the guard cannot check it for an ML-KEM group; use one that includes tls.X25519MLKEM768", rel, line)
			}
		}
		if field == "MaxVersion" {
			addr, isAddr := value.(*ast.UnaryExpr)
			if isAddr {
				// The declarations the pointer comes from: the value itself
				// when written in place, otherwise every declaration of the
				// last name resolve followed (all alike, or it would not
				// resolve).
				from := []ast.Expr{addr}
				for e, i := ast.Unparen(orig), 0; i < 8; i++ {
					id, ok := e.(*ast.Ident)
					if !ok || decls[id.Name] == nil {
						break
					}
					from, e = declared[id.Name], ast.Unparen(decls[id.Name])
				}
				isAddr = slices.ContainsFunc(from, func(v ast.Expr) bool {
					if pkgValues[ast.Unparen(v)] {
						return true
					}
					s := declSpan(v.Pos())
					return s.from <= use && use < s.to
				})
			}
			switch v, ok := version(value, 0); {
			case isStringLit(value): // another type's field, as in an API type's TLS spec
			case isAddr && addr.Op == token.AND: // the same, held by pointer
			case !ok && inConfig:
				errorf("%s:%d: MaxVersion is not a constant expression the guard can evaluate; leave it unset or use tls.VersionTLS13%s", rel, line, shadowNote)
			case ok && v != 0 && v < tls13:
				errorf("%s:%d: MaxVersion rules out TLS 1.3 and with it the post-quantum key exchange", rel, line)
			}
		}
	}
	// inferred holds the type of literals whose type is left out, taken from
	// the enclosing slice or map (keys too) at any depth, as in
	// map[string][]tls.Config{"x": {{MaxVersion: v}}}.
	inferred := map[*ast.CompositeLit]ast.Expr{}
	// infer records typ for elt when elt is a literal with its type left out;
	// for a *T typ that is T, since {...} there stands for &T{...}. Parens
	// around the type, as in [](*tls.Config), are looked through. A nil typ
	// records nothing.
	infer := func(elt, typ ast.Expr) {
		typ = deref(typ)
		if lit, ok := elt.(*ast.CompositeLit); ok && lit.Type == nil && typ != nil {
			inferred[lit] = typ
		}
	}
	// field returns the field an expression writes, looking through parens,
	// indexing and slicing, as in x.CurvePreferences[0]; whole is false when
	// only its elements are written.
	field := func(e ast.Expr) (sel *ast.SelectorExpr, whole bool) {
		whole = true
		for {
			switch x := ast.Unparen(e).(type) {
			case *ast.IndexExpr:
				e, whole = x.X, false
			case *ast.SliceExpr:
				e, whole = x.X, false
			case *ast.SelectorExpr:
				return x, whole
			default:
				return nil, whole
			}
		}
	}
	// fieldWritten fails a field written in a way that leaves its value one
	// the guard cannot evaluate: x.F op= v, x.F++, &x.F, for _, x.F = range,
	// passing x.CurvePreferences to a call, copy(x.F, v), append(x.F[:k], v)
	// and element writes such as x.CurvePreferences[0] = v,
	// x.CurvePreferences[0]++ or &x.CurvePreferences[0]. The last three
	// rewrite a list in place, which no API type's generated code does, so
	// always is set for them; the rest fail where tlsField says x.F is a
	// tls.Config field. append(x.F, v) writes only past x.F's end, and
	// append(x.F[:0:0], v) only into a new array.
	fieldWritten := func(e ast.Expr, always bool) {
		if sel, _ := field(e); sel != nil && (always || tlsField(sel)) {
			check(sel.Sel.Name, &ast.BadExpr{From: e.Pos(), To: e.End()}, true)
		}
	}
	// element reports whether e writes only an element of a field, as in
	// x.CurvePreferences[0]; outside a call's arguments nothing else that
	// field looks through, such as a slice, can be written.
	element := func(e ast.Expr) bool {
		_, whole := field(e)
		return !whole
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CompositeLit:
			typ := n.Type
			if typ == nil {
				typ = inferred[n]
			}
			var key, elem ast.Expr
			switch t := typ.(type) {
			case *ast.ArrayType:
				elem = t.Elt
			case *ast.MapType:
				key, elem = t.Key, t.Value
			}
			for _, elt := range n.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					infer(kv.Key, key)
					elt = kv.Value
				}
				infer(elt, elem)
			}
			inConfig := isTLSConfig(typ)
			for _, elt := range n.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					if id, ok := kv.Key.(*ast.Ident); ok {
						check(id.Name, kv.Value, inConfig)
					}
				}
			}
		case *ast.AssignStmt:
			for i, lhs := range n.Lhs {
				sel, whole := field(lhs)
				if sel == nil {
					continue
				}
				if !whole || n.Tok != token.ASSIGN {
					// Element writes, and x.F op= v whose new value depends
					// on the old one. A list whose element takes a string
					// literal, as in spec.CurvePreferences[0] = "X25519", is
					// another type's: no CurveID is a string.
					if !whole && n.Tok == token.ASSIGN && len(n.Rhs) == len(n.Lhs) && isStringLit(n.Rhs[i]) {
						continue
					}
					fieldWritten(lhs, !whole)
					continue
				}
				var value ast.Expr
				switch {
				case len(n.Rhs) == len(n.Lhs):
					value = n.Rhs[i]
				case len(n.Rhs) == 1: // a, b = f(): every name takes a result of the one call
					value = n.Rhs[0]
				default:
					continue
				}
				check(sel.Sel.Name, value, tlsField(sel))
			}
		case *ast.IncDecStmt:
			fieldWritten(n.X, element(n.X))
		case *ast.UnaryExpr:
			if n.Op == token.AND { // may be written through the pointer
				fieldWritten(n.X, element(n.X))
			}
		case *ast.RangeStmt: // for _, x.F = range: a key or value is nil when left out
			fieldWritten(n.Key, element(n.Key))
			fieldWritten(n.Value, element(n.Value))
		case *ast.CallExpr:
			// A call may rewrite a curve list's elements; a version is
			// passed by value. copy rewrites its destination in place, and
			// append the elements past a slice of the field, as in
			// append(x.CurvePreferences[:0], v). One that adds a string
			// literal, or copies from a list literal of strings, works on
			// another type's list.
			name, isBuiltin := builtin(n.Fun, "copy", "append")
			if isBuiltin && slices.ContainsFunc(n.Args[min(len(n.Args), 1):], func(a ast.Expr) bool {
				lit, isLit := ast.Unparen(a).(*ast.CompositeLit)
				return isStringLit(a) || isLit && notCurves(lit)
			}) {
				break
			}
			for _, arg := range writable(n) {
				if sel, _ := field(arg); sel != nil && sel.Sel.Name == "CurvePreferences" {
					_, sliced := ast.Unparen(arg).(*ast.SliceExpr)
					fieldWritten(arg, isBuiltin && (name == "copy" || sliced))
				}
			}
		}
		return true
	})
}
