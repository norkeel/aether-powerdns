package pqtlsguard

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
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
// (directly, by copy or append, by any call it is given to as an argument or
// receiver but len or cap, or through a name it was copied to or from), or
// that is declared twice with different values, anywhere in the file, stays
// unresolved; copy's source, append's added elements and an indexed element
// such as curves[0] are only read. A constant spelled through a crypto/tls
// import name that is also a local somewhere in the file is not trusted. A
// literal counts as a tls.Config by its written type (or its enclosing slice
// or map's, when elided); a write to x.F is matched by field name only, and
// counts as a tls.Config field when the file imports crypto/tls or x is a
// TLSConfig or TLSClientConfig field. There, writes the guard cannot
// evaluate (op=, x.F++, &x.F, range, copy, append, element writes, passing
// x.CurvePreferences to a call as above, or sharing it with a name whose
// elements are then written) fail; elsewhere, as in an API type's generated
// deep copy, they pass. A []string literal is never a curve list. A list
// stored in a struct or container, or returned from a function, may still
// have its elements rewritten unseen. That is enough to catch an opt-out
// written in a normal way; the handshake test and code review cover the rest.
func checkTLSFields(t *testing.T, fset *token.FileSet, rel string, src []byte) {
	t.Helper()
	file, err := parser.ParseFile(fset, rel, src, parser.SkipObjectResolution)
	if err != nil {
		t.Error(err)
		return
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
	// deref looks through parens and one pointer, as in (*T) or *(T).
	deref := func(e ast.Expr) ast.Expr {
		e = ast.Unparen(e)
		if star, ok := e.(*ast.StarExpr); ok {
			e = ast.Unparen(star.X)
		}
		return e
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
	// declare records what name holds. Without scopes the guard cannot tell
	// which of two declarations with different values (in two functions,
	// say) a use refers to, so such a name stays unresolved.
	declare := func(name string, value ast.Expr) {
		if prev, ok := decls[name]; ok && !unresolvable[name] && !bytes.Equal(text(prev), text(value)) {
			unresolvable[name] = true
		}
		decls[name] = value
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
	var passed []string
	// writable returns the arguments whose elements a call may rewrite: none
	// for len and cap, the first for copy and append (copy's source and
	// append's added elements are only read), and every one for any other
	// call. An indexed element, as in f(curves[0]), is passed by value and so
	// is left out.
	writable := func(call *ast.CallExpr) []ast.Expr {
		args := call.Args
		if fn, ok := ast.Unparen(call.Fun).(*ast.Ident); ok {
			switch fn.Name {
			case "len", "cap":
				return nil
			case "copy", "append":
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
	// c := box.([]tls.CurveID) or b := T(curves).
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
				if len(n.Names) == len(n.Values) {
					alias(name.Name, n.Values[i])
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
						alias(id.Name, n.Rhs[i])
					}
				}
			}
			if n.Tok != token.DEFINE {
				for _, lhs := range n.Lhs {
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
			// into its first argument's backing array.
			if fn, ok := n.Fun.(*ast.Ident); ok && (fn.Name == "copy" || fn.Name == "append") && len(n.Args) > 0 {
				written(n.Args[0], true)
			}
			for _, arg := range writable(n) {
				if id, _ := target(arg); id != nil {
					passed = append(passed, id.Name)
				}
			}
			// A method's receiver is given to the call too, as in
			// curves.pin() on a named list type.
			if fn, ok := ast.Unparen(n.Fun).(*ast.SelectorExpr); ok {
				if _, isElem := ast.Unparen(fn.X).(*ast.IndexExpr); !isElem {
					if id, _ := target(fn.X); id != nil {
						passed = append(passed, id.Name)
					}
				}
			}
		case *ast.RangeStmt:
			written(n.Key, false)
			written(n.Value, false)
		case *ast.FuncDecl:
			params(n.Recv)
		case *ast.FuncType:
			params(n.Params)
			params(n.Results)
		}
		return true
	})
	// tlsField reports whether a write to x.F is judged as a tls.Config
	// field: in a file that imports crypto/tls, even where a local shadows
	// the package name, and anywhere through a TLSConfig or TLSClientConfig
	// field, as in srv.TLSConfig.MaxVersion = v on an http.Server. Elsewhere
	// x may be an unrelated type, such as an API type with a MaxVersion or
	// CurvePreferences field and its generated deep copy, so only a known
	// pre-1.3 version or a list literal without ML-KEM fails there.
	importsTLS := len(tlsNames) > 0
	tlsField := func(sel *ast.SelectorExpr) bool {
		var parent string
		switch x := ast.Unparen(sel.X).(type) {
		case *ast.SelectorExpr:
			parent = x.Sel.Name
		case *ast.Ident:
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
	for _, name := range passed {
		if listLike(name) {
			elemWritten[name] = true
			unresolvable[name] = true
		}
	}
	for queue := slices.Collect(maps.Keys(elemWritten)); len(queue) > 0; queue = queue[1:] {
		for _, from := range aliasOf[queue[0]] {
			if !elemWritten[from] {
				elemWritten[from] = true
				unresolvable[from] = true
				queue = append(queue, from)
			}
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
		t.Errorf("%s:%d: CurvePreferences is shared with a name whose elements are written, so the guard cannot check it for an ML-KEM group", rel, line)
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
	// inConfig is true for a field of a tls.Config literal, and for x.F = v
	// where tlsField says so; there a MaxVersion the guard cannot
	// evaluate fails, elsewhere the field may belong to an unrelated type and
	// only a known pre-1.3 value fails.
	// isStrings reports whether a written list type is []string, which no
	// tls.Config field holds.
	isStrings := func(typ ast.Expr) bool {
		if arr, ok := typ.(*ast.ArrayType); ok {
			elt, ok := ast.Unparen(arr.Elt).(*ast.Ident)
			return ok && elt.Name == "string"
		}
		return false
	}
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
			case isLit && isStrings(lit.Type): // another type's field, as in an API type's default
			case isLit:
				t.Errorf("%s:%d: CurvePreferences has no ML-KEM group; leave it unset or include tls.X25519MLKEM768%s", rel, line, shadowNote)
			default:
				t.Errorf("%s:%d: CurvePreferences is not a list literal declared in this file, so the guard cannot check it for an ML-KEM group; use one that includes tls.X25519MLKEM768", rel, line)
			}
		}
		if field == "MaxVersion" {
			switch v, ok := version(value, 0); {
			case !ok && inConfig:
				t.Errorf("%s:%d: MaxVersion is not a constant expression the guard can evaluate; leave it unset or use tls.VersionTLS13%s", rel, line, shadowNote)
			case ok && v != 0 && v < tls13:
				t.Errorf("%s:%d: MaxVersion rules out TLS 1.3 and with it the post-quantum key exchange", rel, line)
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
	// copy(x.F, v) and element writes such as x.CurvePreferences[0] = v,
	// where tlsField says x.F is judged as a tls.Config field.
	fieldWritten := func(e ast.Expr) {
		if sel, _ := field(e); sel != nil && tlsField(sel) {
			check(sel.Sel.Name, &ast.BadExpr{From: e.Pos(), To: e.End()}, true)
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
				sel, whole := field(lhs)
				if sel == nil {
					continue
				}
				if !whole || n.Tok != token.ASSIGN {
					// Element writes, and x.F op= v whose new value depends
					// on the old one.
					fieldWritten(lhs)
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
			fieldWritten(n.X)
		case *ast.UnaryExpr:
			if n.Op == token.AND { // may be written through the pointer
				fieldWritten(n.X)
			}
		case *ast.RangeStmt: // for _, x.F = range: a key or value is nil when left out
			fieldWritten(n.Key)
			fieldWritten(n.Value)
		case *ast.CallExpr:
			// A call may rewrite a curve list's elements; a version is
			// passed by value.
			for _, arg := range writable(n) {
				if sel, _ := field(arg); sel != nil && sel.Sel.Name == "CurvePreferences" {
					fieldWritten(arg)
				}
			}
		}
		return true
	})
}
