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
	"strings"
	"testing"
	"time"
)

// mlkemOptOut is the GODEBUG setting that drops X25519MLKEM768 from the
// default key exchanges.
var mlkemOptOut = []byte("tlsmlkem=0")

// Without TLS 1.3 there is no ML-KEM key exchange at all.
var preTLS13Re = regexp.MustCompile(`Version(SSL30|TLS1[0-2])\b`)

// maxScanSize skips large generated or binary files in the source scan.
const maxScanSize = 1 << 20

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
// cannot see: //go:debug lines in main packages, GODEBUG in Dockerfiles and
// manifests, and tls.Configs that pin curves without ML-KEM or cap the
// version below TLS 1.3.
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
		if info, err := d.Info(); err != nil || info.Size() > maxScanSize {
			return err
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if bytes.Contains(src, mlkemOptOut) {
			t.Errorf("%s sets GODEBUG %s, which turns off the post-quantum TLS key exchange", rel, mlkemOptOut)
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
	check := func(field string, value ast.Expr) {
		if field != "CurvePreferences" && field != "MaxVersion" {
			return
		}
		text := types.ExprString(value)
		line := fset.Position(value.Pos()).Line
		if field == "CurvePreferences" && text != "nil" && !strings.Contains(text, "MLKEM") {
			t.Errorf("%s:%d: CurvePreferences = %s has no ML-KEM group; leave it unset or list tls.X25519MLKEM768 first", rel, line, text)
		}
		if field == "MaxVersion" && preTLS13Re.MatchString(text) {
			t.Errorf("%s:%d: MaxVersion = %s rules out TLS 1.3 and with it the post-quantum key exchange", rel, line, text)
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
				if sel, ok := lhs.(*ast.SelectorExpr); ok && i < len(n.Rhs) {
					check(sel.Sel.Name, n.Rhs[i])
				}
			}
		}
		return true
	})
}
