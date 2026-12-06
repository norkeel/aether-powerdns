package pqtlsguard

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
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

// mlkemGroups are crypto/tls's post-quantum hybrid CurveIDs.
var mlkemGroups = map[string]bool{
	"X25519MLKEM768": true, "SecP256r1MLKEM768": true, "SecP384r1MLKEM1024": true,
}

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
// default=), GODEBUG in Dockerfiles and manifests, and tls.Configs that pin
// curves without ML-KEM or cap the version below TLS 1.3.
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
		if !d.Type().IsRegular() || strings.HasSuffix(path, ".md") { // prose may name the setting
			return nil
		}
		src, err := os.ReadFile(path)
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
		if strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") &&
			(bytes.Contains(src, []byte("CurvePreferences")) || bytes.Contains(src, []byte("MaxVersion"))) {
			checkTLSFields(t, fset, rel, src)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// checkTLSFields flags CurvePreferences without an ML-KEM group and
// MaxVersion below TLS 1.3, in composite literals and assignments alike.
//
// It is a syntax-only scan by design, with no type checking: names resolve to
// a declaration in the same file by name alone (no scopes, no later
// reassignment), and a name (even VersionTLS13 or nil) that is also a parameter, a range variable, a
// multi-value assignment or a narrow-typed var anywhere in the file stays
// unresolved. A literal counts as a tls.Config by its written type (or its
// enclosing slice or map's, when elided); assignments are matched by field
// name only. That is enough to catch an opt-out written in a normal way; the
// handshake test and code review cover the rest.
func checkTLSFields(t *testing.T, fset *token.FileSet, rel string, src []byte) {
	t.Helper()
	file, err := parser.ParseFile(fset, rel, src, parser.SkipObjectResolution)
	if err != nil {
		t.Error(err)
		return
	}
	// Consts and vars declared in this file (var, const and :=), so that
	// "MaxVersion: maxTLS" is judged by what maxTLS holds, not by its name.
	decls := map[string]ast.Expr{}
	// Names with any declaration that cannot be judged stay unresolved, even
	// if another declaration of the same name elsewhere in the file could be.
	unresolvable := map[string]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.ValueSpec:
			// Only declarations whose type is known to be safe are kept: a
			// narrower or named integer type (uint8, type small uint8) wraps
			// differently from the uint16 arithmetic below, so such names stay
			// unresolved. Curve lists and tls.CurveID values are kept.
			safe := len(n.Names) == len(n.Values)
			switch typ := n.Type.(type) {
			case nil, *ast.ArrayType:
			case *ast.Ident:
				safe = safe && (intTypes[typ.Name] || typ.Name == "CurveID")
			case *ast.SelectorExpr:
				safe = safe && typ.Sel.Name == "CurveID"
			default:
				safe = false
			}
			for i, name := range n.Names {
				if safe {
					decls[name.Name] = n.Values[i]
				} else {
					unresolvable[name.Name] = true
				}
			}
		case *ast.AssignStmt:
			if n.Tok == token.DEFINE {
				for i, lhs := range n.Lhs {
					if id, ok := lhs.(*ast.Ident); ok {
						if len(n.Lhs) == len(n.Rhs) {
							decls[id.Name] = n.Rhs[i]
						} else {
							unresolvable[id.Name] = true
						}
					}
				}
			}
		case *ast.RangeStmt:
			if n.Tok == token.DEFINE {
				for _, e := range []ast.Expr{n.Key, n.Value} {
					if id, ok := e.(*ast.Ident); ok {
						unresolvable[id.Name] = true
					}
				}
			}
		case *ast.FuncType:
			for _, list := range []*ast.FieldList{n.Params, n.Results} {
				if list == nil {
					continue
				}
				for _, field := range list.List {
					for _, name := range field.Names {
						unresolvable[name.Name] = true
					}
				}
			}
		}
		return true
	})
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
	// dot-imported X, for the tables above.
	constName := func(e ast.Expr) string {
		switch e := e.(type) {
		case *ast.SelectorExpr:
			return e.Sel.Name
		case *ast.Ident:
			return e.Name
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
			if mlkemGroups[constName(resolve(elt))] {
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
			if fn, ok := e.Fun.(*ast.Ident); ok && intTypes[fn.Name] && len(e.Args) == 1 {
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
	// Errors name the file, line and field only: the value's source text could
	// hold anything, and CI logs are widely readable.
	// inConfig is true for a field of a tls.Config literal; there a
	// MaxVersion the guard cannot evaluate fails, elsewhere the field may
	// belong to an unrelated type and only a known pre-1.3 value fails.
	check := func(field string, value ast.Expr, inConfig bool) {
		if field != "CurvePreferences" && field != "MaxVersion" {
			return
		}
		line := fset.Position(value.Pos()).Line
		value = resolve(value)
		if field == "CurvePreferences" {
			lit, isLit := value.(*ast.CompositeLit)
			id, isIdent := value.(*ast.Ident)
			switch {
			case isIdent && id.Name == "nil":
			case isLit && (len(lit.Elts) == 0 || hasMLKEM(lit)): // empty means the default
			case isLit:
				t.Errorf("%s:%d: CurvePreferences has no ML-KEM group; leave it unset or include tls.X25519MLKEM768", rel, line)
			default:
				t.Errorf("%s:%d: CurvePreferences is not a list literal declared in this file, so the guard cannot check it for an ML-KEM group; use one that includes tls.X25519MLKEM768", rel, line)
			}
		}
		if field == "MaxVersion" {
			switch v, ok := version(value, 0); {
			case !ok && inConfig:
				t.Errorf("%s:%d: MaxVersion is not a constant expression the guard can evaluate; leave it unset or use tls.VersionTLS13", rel, line)
			case ok && v != 0 && v < tls13:
				t.Errorf("%s:%d: MaxVersion rules out TLS 1.3 and with it the post-quantum key exchange", rel, line)
			}
		}
	}
	// The names crypto/tls is imported under in this file; "." is a dot import.
	tlsNames := map[string]bool{}
	for _, imp := range file.Imports {
		if path, err := strconv.Unquote(imp.Path.Value); err == nil && path == "crypto/tls" {
			if imp.Name == nil {
				tlsNames["tls"] = true
			} else {
				tlsNames[imp.Name.Name] = true
			}
		}
	}
	// isTLSConfig reports whether a written type is tls.Config or *tls.Config.
	isTLSConfig := func(typ ast.Expr) bool {
		if star, ok := typ.(*ast.StarExpr); ok {
			typ = star.X
		}
		switch typ := typ.(type) {
		case *ast.SelectorExpr:
			pkg, ok := typ.X.(*ast.Ident)
			return ok && tlsNames[pkg.Name] && typ.Sel.Name == "Config"
		case *ast.Ident:
			return tlsNames["."] && typ.Name == "Config"
		}
		return false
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
		typ = ast.Unparen(typ)
		if star, ok := typ.(*ast.StarExpr); ok {
			typ = ast.Unparen(star.X)
		}
		if lit, ok := elt.(*ast.CompositeLit); ok && lit.Type == nil && typ != nil {
			inferred[lit] = typ
		}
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
				sel, ok := lhs.(*ast.SelectorExpr)
				switch {
				case !ok:
				case len(n.Rhs) == len(n.Lhs):
					check(sel.Sel.Name, n.Rhs[i], false)
				case len(n.Rhs) == 1: // a, b = f(): every name takes a result of the one call
					check(sel.Sel.Name, n.Rhs[0], false)
				}
			}
		}
		return true
	})
}
