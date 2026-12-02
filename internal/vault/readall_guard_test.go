package vault

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNoUnboundedResponseBodyReads fails if any io.ReadAll remains in this
// package outside the two places allowed to use it: the capped error-body
// helper, and the 2xx success read of the bytes decrypt path (whose buffer is
// zeroed after use). Every non-2xx body must go through readVaultErrorBody.
func TestNoUnboundedResponseBodyReads(t *testing.T) {
	allowed := map[string]int{
		"readVaultErrorBody":           1,
		"TransitDecryptBytesWithToken": 1,
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]int{}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "ReadAll" {
					return true
				}
				if pkg, ok := sel.X.(*ast.Ident); ok && (pkg.Name == "io" || pkg.Name == "ioutil") {
					found[fn.Name.Name]++
					if found[fn.Name.Name] > allowed[fn.Name.Name] {
						t.Errorf("%s: unbounded %s.ReadAll in %s; use readVaultErrorBody for error bodies",
							fset.Position(call.Pos()), pkg.Name, fn.Name.Name)
					}
				}
				return true
			})
		}
	}
	for fn, want := range allowed {
		if found[fn] != want {
			t.Errorf("allowlisted %s has %d ReadAll calls, want %d (update the allowlist deliberately)", fn, found[fn], want)
		}
	}
}
