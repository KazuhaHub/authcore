package captcha_test

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestNoBase64CaptchaDependency guards the reason the digit driver lives in
// this module: base64Captcha embeds font files, some without a licence, and
// every binary that imports it redistributes them. Importing captcha must not
// pull it in; only the opt-in captcha/b64driver may.
func TestNoBase64CaptchaDependency(t *testing.T) {
	goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
	cmd := exec.Command(goBin, "list", "-deps", ".")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Skipf("go list unavailable: %v\n%s", err, out)
	}
	for _, pkg := range strings.Fields(string(out)) {
		if strings.Contains(pkg, "mojocn/base64Captcha") || strings.Contains(pkg, "golang/freetype") {
			t.Errorf("package captcha depends on %s; it must not embed base64Captcha's fonts", pkg)
		}
	}
}
