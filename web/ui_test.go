package web

import (
	"io/fs"
	"strings"
	"testing"
)

func readAsset(t *testing.T, name string) string {
	t.Helper()
	if !Available() {
		t.Skip("noui build has no embedded assets")
	}
	b, err := fs.ReadFile(FS(), name)
	if err != nil {
		t.Fatalf("asset %s: %v", name, err)
	}
	return string(b)
}

func TestEmbeddedAssetsExist(t *testing.T) {
	if !Available() {
		t.Skip("noui build has no embedded assets")
	}
	for _, name := range []string{
		"index.html", "styles.css", "js/app.js", "js/api.js", "js/lib.js",
		"favicon.svg", "vendor/vue.global.prod.js", "vendor/VUE-LICENSE.txt",
	} {
		if _, err := fs.Stat(FS(), name); err != nil {
			t.Errorf("%s is not embedded: %v", name, err)
		}
	}
}

func TestIndexReferencesLocalAssets(t *testing.T) {
	index := readAsset(t, "index.html")
	for _, want := range []string{"/ui/styles.css", "/ui/vendor/vue.global.prod.js", "/ui/js/app.js", `id="app"`} {
		if !strings.Contains(index, want) {
			t.Errorf("index.html is missing %q", want)
		}
	}
	for _, bad := range []string{"http://", "https://", "unpkg", "cdn."} {
		if strings.Contains(index, bad) {
			t.Errorf("index.html references external resource %q", bad)
		}
	}
}

func TestCSSFollowsDesignRules(t *testing.T) {
	css := readAsset(t, "styles.css")
	for _, want := range []string{
		"--ds-bg", "--ds-surface", "--ds-text", "--ds-accent", "--ds-hit: 44px",
		"font-variant-numeric: tabular-nums", "min-height: var(--ds-hit)",
		":focus-visible",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("styles.css is missing %q", want)
		}
	}
	for _, bad := range []string{
		"linear-gradient", "radial-gradient", "conic-gradient",
		"backdrop-filter", "perspective", "rotate3d", "translate3d", "matrix3d",
	} {
		if strings.Contains(css, bad) {
			t.Errorf("styles.css contains forbidden style %q", bad)
		}
	}
}

func TestAppIsVueWithoutThirdPartyUILibraries(t *testing.T) {
	app := readAsset(t, "js/app.js")
	if !strings.Contains(app, "Vue") || !strings.Contains(app, "createApp") {
		t.Fatal("app.js does not use Vue 3")
	}
	for _, bad := range []string{"element-plus", "ant-design", "vuetify", "naive-ui", "bootstrap", "tailwind"} {
		if strings.Contains(strings.ToLower(app), bad) {
			t.Errorf("app.js references %q", bad)
		}
	}
	for _, line := range strings.Split(app, "\n") {
		idx := strings.Index(line, " from '")
		if idx < 0 {
			continue
		}
		rest := line[idx+len(" from '"):]
		end := strings.Index(rest, "'")
		if end < 0 {
			continue
		}
		mod := rest[:end]
		if !strings.HasPrefix(mod, "./") && !strings.HasPrefix(mod, "../") {
			t.Errorf("app.js imports a non-local module: %s", mod)
		}
	}
	vue := readAsset(t, "vendor/vue.global.prod.js")
	if len(vue) < 100000 || !strings.Contains(vue, "createApp") {
		t.Fatalf("vendored Vue build looks wrong (%d bytes)", len(vue))
	}
}
