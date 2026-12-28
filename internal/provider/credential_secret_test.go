package provider

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/go-version"
	"github.com/hashicorp/hc-install/product"
	"github.com/hashicorp/hc-install/releases"
)

const credentialLeakCode = `
terraform {
  required_providers {
    subimage = { source = "subimagesec/subimage" }
  }
}

variable "token" {
  type      = string
  ephemeral = true
}

variable "field" {
  type      = string
  ephemeral = true
}

variable "generation" {
  type = number
}

# Terraform stores this value, so the search has to find it.
variable "control" {
  type = string
}

resource "terraform_data" "control" {
  input = var.control
}

# The state has these three only in base64. The text that the search looks for starts at
# another place in each, so its base64 form is another one.
resource "terraform_data" "encoded" {
  input = [
    base64encode("encoded-value-at-the-start"),
    base64encode("1encoded-value-after-one-character"),
    base64encode("12encoded-value-after-two-characters"),
  ]
}

resource "subimage_credential" "one" {
  type              = "github.pat"
  name              = var.control
  secret_wo         = var.token
  secret_wo_version = var.generation
}

resource "subimage_credential" "several" {
  type              = "snowflake.key_pair"
  settings          = { account = "EXAMPLE", user = "EXAMPLE" }
  secret_fields_wo  = { private_key = var.field, passphrase = var.token }
  secret_wo_version = var.generation
}

resource "subimage_credential_verification" "one" {
  credential_id = subimage_credential.one.id
  change_id     = subimage_credential.one.change_id
}
`

// This test runs the terraform command as a user does, with its full debug log, and
// searches every file that it leaves for the secrets.
func TestCredentialSecretStaysOutOfTerraformsFiles(t *testing.T) {
	fake := newCredentialFake(t)
	terraform, work := credentialTerraform(t), t.TempDir()
	_, settings := buildProvider(t)
	writeCredentialFile(t, filepath.Join(work, "main.tf"), credentialLeakCode)

	const control = "control-value-that-terraform-stores"
	var secrets []string
	run := func(generation int, wantError string, arguments ...string) {
		t.Helper()
		command := exec.Command(terraform, arguments...)
		command.Dir = work
		command.Env = append(os.Environ(),
			"TF_CLI_CONFIG_FILE="+settings, "TF_LOG=TRACE", "TF_LOG_PATH="+filepath.Join(work, "debug.log"), "TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1",
			"TF_VAR_token="+secrets[len(secrets)-2], "TF_VAR_field="+secrets[len(secrets)-1],
			fmt.Sprintf("TF_VAR_generation=%d", generation), "TF_VAR_control="+control)
		output, err := command.CombinedOutput()
		writeCredentialFile(t, filepath.Join(work, fmt.Sprintf("output-%d-%s.txt", generation, arguments[0])), string(output))
		if (err != nil) != (wantError != "") || !strings.Contains(string(output), wantError) {
			t.Fatalf("terraform %s: error = %v, want %q\n%s", strings.Join(arguments, " "), err, wantError, output)
		}
	}
	rotate := func(generation int) {
		secrets = append(secrets, fmt.Sprintf("example-token-%d-Zq7RkP2v", generation), fmt.Sprintf("example-field-%d-Wm4TxB9s", generation))
	}

	for generation := 1; generation <= 2; generation++ {
		rotate(generation)
		plan := fmt.Sprintf("plan-%d", generation)
		run(generation, "", "plan", "-input=false", "-out="+plan)
		run(generation, "", "show", "-json", plan)
		run(generation, "", "apply", "-input=false", plan)
	}
	// The messages of a failed apply can end up in the logs of a CI system.
	fake.set(func() { fake.refuseSecrets = true })()
	rotate(3)
	run(3, "refused the value", "apply", "-input=false", "-auto-approve")
	fake.set(func() { fake.refuseSecrets, fake.quotePatches = false, true })()
	rotate(4)
	run(4, "", "apply", "-input=false", "-auto-approve")
	// Terraform wraps its lines, so each of these is one word.
	for output, want := range map[string]string{"output-3-apply.txt": "(secret)", "output-4-apply.txt": "quote"} {
		if text := string(credentialFilesIn(t, work)[output]); !strings.Contains(text, want) {
			t.Errorf("%s doesn't have %q:\n%s", output, want, text)
		}
	}

	sent := strings.Join(fake.bodies, "\n")
	for _, secret := range secrets {
		if !strings.Contains(sent, secret) {
			t.Errorf("the provider never sent %q, so the search proves nothing", secret)
		}
	}
	found := map[string]bool{}
	for name, content := range credentialFilesIn(t, work) {
		for _, secret := range secrets {
			if holdsCredentialSecret(content, secret) {
				t.Errorf("%s holds the secret %q", name, secret)
			}
		}
		found[name] = holdsCredentialSecret(content, control)
	}
	for _, name := range []string{"plan-1/tfplan", "plan-2/tfplan", "terraform.tfstate", "terraform.tfstate.backup", "output-1-show.txt"} {
		if !found[name] {
			t.Errorf("the search didn't find the control value in %s, so it proves nothing about it. Files: %v", name, found)
		}
	}
	for _, encoded := range []string{"encoded-value-at-the-start", "encoded-value-after-one-character", "encoded-value-after-two-characters"} {
		if !holdsCredentialSecret(credentialFilesIn(t, work)["terraform.tfstate"], encoded) {
			t.Errorf("the search didn't find %q in the state, so it misses base64", encoded)
		}
	}
	log := string(credentialFilesIn(t, work)["debug.log"])
	for _, want := range []string{"[TRACE]", "terraform-provider-subimage", "ApplyResourceChange"} {
		if !strings.Contains(log, want) {
			t.Errorf("the debug log has no %s, so it isn't the full log", want)
		}
	}
}

// holdsCredentialSecret reports whether the content has the text, as it is or in base64.
// The two alphabets of base64 are the same for letters, digits, and hyphens.
func holdsCredentialSecret(content []byte, text string) bool {
	if bytes.Contains(content, []byte(text)) {
		return true
	}
	for offset := range 3 {
		// The first and the last characters also depend on what is next to the text.
		padded := append(make([]byte, offset), text...)
		padded = padded[:len(padded)/3*3]
		if bytes.Contains(content, []byte(base64.StdEncoding.EncodeToString(padded)[(offset*8+5)/6:])) {
			return true
		}
	}
	return false
}

// credentialFilesIn returns every file under a directory, and each file inside a plan, which
// is a ZIP archive.
func credentialFilesIn(t *testing.T, directory string) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	err := filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		name, err := filepath.Rel(directory, path)
		if err != nil {
			return err
		}
		files[name] = content
		archive, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
		if err != nil {
			return nil
		}
		for _, member := range archive.File {
			reader, err := member.Open()
			if err != nil {
				return err
			}
			if files[name+"/"+member.Name], err = io.ReadAll(reader); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func writeCredentialFile(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// buildProvider returns the provider's binary, and the settings that make the terraform
// command use it.
func buildProvider(t *testing.T) (binary, settings string) {
	t.Helper()
	plugins := t.TempDir()
	binary, settings = filepath.Join(plugins, "terraform-provider-subimage"), filepath.Join(plugins, "terraform.tfrc")
	if output, err := exec.Command("go", "build", "-o", binary, "../..").CombinedOutput(); err != nil {
		t.Fatalf("can't build the provider: %s\n%s", err, output)
	}
	writeCredentialFile(t, settings, fmt.Sprintf("provider_installation {\n  dev_overrides {\n    \"subimagesec/subimage\" = %q\n  }\n  direct {}\n}\n", plugins))
	return binary, settings
}

// credentialTerraform finds Terraform where terraform-plugin-testing does, and
// downloads it if there is none.
func credentialTerraform(t *testing.T) string {
	t.Helper()
	if command := os.Getenv("TF_ACC_TERRAFORM_PATH"); command != "" {
		return command
	}
	if command, err := exec.LookPath("terraform"); err == nil {
		return command
	}
	installer := &releases.LatestVersion{Product: product.Terraform, InstallDir: t.TempDir(), Constraints: version.MustConstraints(version.NewConstraint(">= 1.11"))}
	command, err := installer.Install(context.Background())
	if err != nil {
		t.Fatalf("can't install Terraform: %s", err)
	}
	return command
}
