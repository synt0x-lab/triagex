package catalog

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalizeIdentity(t *testing.T) {
	t.Parallel()
	tests := []struct {
		typ  AssetType
		in   string
		want string
	}{
		// Repositories: every common spelling of the same repository.
		{AssetRepository, "https://github.com/Acme/Payments.git", "github.com/acme/payments"},
		{AssetRepository, "https://x-access-token:secret@github.com/acme/payments/", "github.com/acme/payments"},
		{AssetRepository, "git@github.com:acme/payments.git", "github.com/acme/payments"},
		{AssetRepository, "ssh://git@github.com:22/acme/payments", "github.com/acme/payments"},
		{AssetRepository, "github.com/acme/payments", "github.com/acme/payments"},
		{AssetRepository, "git.example.com:8443/group/sub/repo", "git.example.com/group/sub/repo"},
		{AssetRepository, "  GitLab.Example.COM./Group/Repo  ", "gitlab.example.com/group/repo"},

		// Container images: tag and digest are versions, not part of the identity.
		{AssetContainerImage, "nginx", "docker.io/library/nginx"},
		{AssetContainerImage, "nginx:1.27", "docker.io/library/nginx"},
		{AssetContainerImage, "docker.io/library/nginx:latest", "docker.io/library/nginx"},
		{AssetContainerImage, "index.docker.io/acme/api", "docker.io/acme/api"},
		{AssetContainerImage, "GHCR.io/Acme/Payments:1.2.3@sha256:abc", "ghcr.io/acme/payments"},
		{AssetContainerImage, "localhost:5000/team/app:dev", "localhost:5000/team/app"},
		{AssetContainerImage, "registry.example.com:8443/a/b/c", "registry.example.com:8443/a/b/c"},
		{AssetContainerImage, "docker://alpine:3", "docker.io/library/alpine"},

		// Web applications: the origin.
		{AssetWebApplication, "https://Pay.Acme.com/login?x=1", "https://pay.acme.com"},
		{AssetWebApplication, "HTTPS://pay.acme.com:443", "https://pay.acme.com"},
		{AssetWebApplication, "http://pay.acme.com:80/", "http://pay.acme.com"},
		{AssetWebApplication, "https://pay.acme.com:8443", "https://pay.acme.com:8443"},
		{AssetWebApplication, "pay.acme.com", "https://pay.acme.com"},
		{AssetWebApplication, "https://user:pw@pay.acme.com", "https://pay.acme.com"},
		{AssetWebApplication, "http://[2001:DB8::1]:8080/x", "http://[2001:db8::1]:8080"},
		{AssetWebApplication, "https://[2001:db8::1]", "https://[2001:db8::1]"},

		// Hosts.
		{AssetHost, "Web01.Example.com.", "web01.example.com"},
		{AssetHost, "10.0.0.1", "10.0.0.1"},
		{AssetHost, "2001:0DB8:0000::0001", "2001:db8::1"},
		{AssetHost, "[2001:db8::1]", "2001:db8::1"},
		{AssetHost, "build_agent.corp", "build_agent.corp"},

		// Cloud accounts.
		{AssetCloudAccount, "AWS:123456789012", "aws:123456789012"},
		{AssetCloudAccount, "azure: 6F1B9E4A-0000-4000-8000-000000000000", "azure:6f1b9e4a-0000-4000-8000-000000000000"},

		// Kubernetes clusters: API URL or name.
		{AssetKubernetesCluster, "https://K8S.example.com:6443/", "https://k8s.example.com:6443"},
		{AssetKubernetesCluster, "Prod-EU-1", "prod-eu-1"},

		// Packages: purl without version, qualifiers, subpath.
		{AssetPackage, "pkg:npm/%40acme/utils@1.2.3", "pkg:npm/%40acme/utils"},
		{AssetPackage, "PKG:Maven/org.acme/core@2.0?type=jar#src", "pkg:maven/org.acme/core"},
		{AssetPackage, "pkg:golang/github.com/acme/lib", "pkg:golang/github.com/acme/lib"},
		{AssetPackage, "pkg:npm/@acme/utils@1.0.0", "pkg:npm/@acme/utils"},

		// Other.
		{AssetOther, "  Legacy   Mainframe ", "legacy mainframe"},
	}
	for _, tt := range tests {
		got, err := NormalizeIdentity(tt.typ, tt.in)
		if err != nil || got != tt.want {
			t.Errorf("NormalizeIdentity(%s, %q) = %q, %v; want %q", tt.typ, tt.in, got, err, tt.want)
		}
	}
}

func TestNormalizeIdentityRejects(t *testing.T) {
	t.Parallel()
	tests := []struct {
		typ AssetType
		in  string
	}{
		{AssetRepository, ""},
		{AssetRepository, "   "},
		{AssetRepository, "https://github.com"},
		{AssetRepository, "not a url"},
		{AssetRepository, "https://github.com/acme/\x00payments"},
		{AssetContainerImage, "Bad Image"},
		{AssetContainerImage, "ghcr.io/acme/UPPER CASE"},
		{AssetContainerImage, "ghcr.io//double"},
		{AssetWebApplication, "ftp://files.example.com"},
		{AssetWebApplication, "javascript:alert(1)"},
		{AssetWebApplication, "https://"},
		{AssetHost, "host name"},
		{AssetHost, "-bad.example.com"},
		{AssetHost, strings.Repeat("a", 64) + ".com"},
		{AssetCloudAccount, "123456789012"},
		{AssetCloudAccount, "aws:"},
		{AssetPackage, "npm/left-pad"},
		{AssetPackage, "pkg:npm"},
		{AssetPackage, "pkg:/left-pad"},
		{AssetOther, strings.Repeat("x", maxIdentityLength+1)},
		{"unknown", "x"},
	}
	for _, tt := range tests {
		got, err := NormalizeIdentity(tt.typ, tt.in)
		var ve *ValidationError
		if !errors.As(err, &ve) {
			t.Errorf("NormalizeIdentity(%s, %q) = %q, %v; want a validation error", tt.typ, tt.in, got, err)
		}
	}
}

// FuzzNormalizeIdentity checks that normalization never panics and is idempotent:
// a key normalizes to itself, so stored keys can be re-normalized safely.
func FuzzNormalizeIdentity(f *testing.F) {
	for _, s := range []string{"https://github.com/a/b.git", "nginx:1", "https://a.b:8443/x", "10.0.0.1", "aws:1", "pkg:npm/a@1", "x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, typ := range AssetTypes {
			key, err := NormalizeIdentity(typ, s)
			if err != nil {
				continue
			}
			again, err := NormalizeIdentity(typ, key)
			// Repository and image keys lose their scheme/defaults, so only stability
			// of the result is required.
			if err != nil || again != key {
				t.Errorf("%s: NormalizeIdentity(%q) = %q, but re-normalizing gives %q, %v", typ, s, key, again, err)
			}
		}
	})
}
