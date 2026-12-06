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
	"go/types"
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

// Without TLS 1.3 there is no ML-KEM key exchange at all.
var preTLS13Re = regexp.MustCompile(`Version(SSL30|TLS1[0-2])$`)

// mlkemRe matches the post-quantum hybrid CurveIDs (X25519MLKEM768,
// SecP256r1MLKEM768, ...).
var mlkemRe = regexp.MustCompile(`MLKEM`)

// oldDefaultRe finds "default=go1.N" in //go:debug lines and godebug
// directives. Any N below 24 rolls every GODEBUG default back to that release,
// tlsmlkem=0 included, without naming tlsmlkem.
var oldDefaultRe = regexp.MustCompile(`\bdefault=go1\.(\d+)\b`)

// tls13 is tls.VersionTLS13's wire value, for MaxVersion numeric literals.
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
	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.ValueSpec:
			if len(n.Names) == len(n.Values) {
				for i, name := range n.Names {
					decls[name.Name] = n.Values[i]
				}
			}
		case *ast.AssignStmt:
			if n.Tok == token.DEFINE && len(n.Lhs) == len(n.Rhs) {
				for i, lhs := range n.Lhs {
					if id, ok := lhs.(*ast.Ident); ok {
						decls[id.Name] = n.Rhs[i]
					}
				}
			}
		}
		return true
	})
	resolve := func(value ast.Expr) ast.Expr {
		for range 8 { // bounded: a const may name another const
			id, ok := ast.Unparen(value).(*ast.Ident)
			if !ok || decls[id.Name] == nil {
				break
			}
			value = decls[id.Name]
		}
		return ast.Unparen(value)
	}
	// names reports whether any identifier in e matches re. It walks the AST
	// because types.ExprString abbreviates composite literals to "T{…}".
	names := func(e ast.Expr, re *regexp.Regexp) bool {
		found := false
		ast.Inspect(e, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && re.MatchString(id.Name) {
				found = true
			}
			return !found
		})
		return found
	}
	// hasMLKEM reports whether a curve list literal names an ML-KEM group
	// among its elements, judging each element by its resolved value.
	hasMLKEM := func(lit *ast.CompositeLit) bool {
		for _, elt := range lit.Elts {
			switch e := resolve(elt).(type) {
			case *ast.SelectorExpr: // tls.X25519MLKEM768
				if mlkemRe.MatchString(e.Sel.Name) {
					return true
				}
			case *ast.Ident: // dot import
				if mlkemRe.MatchString(e.Name) {
					return true
				}
			}
		}
		return false
	}
	// Errors name the file, line and field only: the value's source text could
	// hold anything, and CI logs are widely readable.
	check := func(field string, value ast.Expr) {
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
			lit, isLit := value.(*ast.BasicLit)
			v, err := strconv.ParseUint(types.ExprString(value), 0, 16)
			if names(value, preTLS13Re) || (isLit && lit.Kind == token.INT && err == nil && v != 0 && v < tls13) {
				t.Errorf("%s:%d: MaxVersion rules out TLS 1.3 and with it the post-quantum key exchange", rel, line)
			}
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.KeyValueExpr:
			if id, ok := n.Key.(*ast.Ident); ok {
				check(id.Name, n.Value)
			}
		case *ast.AssignStmt:
			for i, lhs := range n.Lhs {
				sel, ok := lhs.(*ast.SelectorExpr)
				switch {
				case !ok:
				case len(n.Rhs) == len(n.Lhs):
					check(sel.Sel.Name, n.Rhs[i])
				case len(n.Rhs) == 1: // a, b = f(): every name takes a result of the one call
					check(sel.Sel.Name, n.Rhs[0])
				}
			}
		}
		return true
	})
}
