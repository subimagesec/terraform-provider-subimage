package client

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/subimagesec/terraform-provider-subimage/internal/client/api"
)

// The other tests answer as Subimage does. These check on a real tenant that it
// still answers that way. They need TF_ACC=1 and the SUBIMAGE_ environment
// variables of a test tenant, and they change nothing there.

func realClient(t *testing.T, clientSecret string) *Client {
	t.Helper()
	if os.Getenv("TF_ACC") == "" {
		t.Skip("TF_ACC isn't set")
	}
	client, err := New(Config{
		Endpoint: os.Getenv("SUBIMAGE_ENDPOINT"), TokenURL: os.Getenv("SUBIMAGE_TOKEN_URL"),
		ClientID: os.Getenv("SUBIMAGE_CLIENT_ID"), ClientSecret: clientSecret,
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestAccMissingItemIsNotFound(t *testing.T) {
	_, err := realClient(t, os.Getenv("SUBIMAGE_CLIENT_SECRET")).
		ConfigurationsGetConfigurationWithResponse(context.Background(), "tf-acc-missing")

	if !IsNotFound(err) {
		t.Errorf("error = %v, want one where IsNotFound is true", err)
	}
}

func TestAccListIsFound(t *testing.T) {
	found, err := realClient(t, os.Getenv("SUBIMAGE_CLIENT_SECRET")).HasList(context.Background(), "/api/configurations")

	if !found || err != nil {
		t.Errorf("HasList = %t, %v, want true", found, err)
	}
}

func TestAccUnknownListIsNotFound(t *testing.T) {
	found, err := realClient(t, os.Getenv("SUBIMAGE_CLIENT_SECRET")).HasList(context.Background(), "/api/tf-acc-unknown")

	if found || err != nil {
		t.Errorf("HasList = %t, %v, want false", found, err)
	}
}

// Subimage has no list of custom rules, which HasItems is for.
func TestAccItemsWithoutAListAreFound(t *testing.T) {
	found, err := realClient(t, os.Getenv("SUBIMAGE_CLIENT_SECRET")).HasItems(context.Background(), "/api/findings/custom-rules")

	if !found || err != nil {
		t.Errorf("HasItems = %t, %v, want true", found, err)
	}
}

func TestAccUnknownItemsAreNotFound(t *testing.T) {
	found, err := realClient(t, os.Getenv("SUBIMAGE_CLIENT_SECRET")).HasItems(context.Background(), "/api/tf-acc-unknown")

	if found || err != nil {
		t.Errorf("HasItems = %t, %v, want false", found, err)
	}
}

func TestAccRefusalNamesTheField(t *testing.T) {
	_, err := realClient(t, os.Getenv("SUBIMAGE_CLIENT_SECRET")).
		ConfigurationsCreateConfigurationWithBodyWithResponse(context.Background(),
			&api.ConfigurationsCreateConfigurationParams{}, "application/json", strings.NewReader(`{}`))

	var refusal *Error
	if !errors.As(err, &refusal) || refusal.StatusCode != 422 || len(refusal.Fields) != 1 || strings.Join(refusal.Fields[0].Path, ".") != "body.type_id" {
		t.Errorf("error = %v, want a 422 that names body.type_id", err)
	}
}

func TestAccWrongSecretIsASignInError(t *testing.T) {
	_, err := realClient(t, "not-the-secret").ConfigurationsGetConfigurationWithResponse(context.Background(), "tf-acc-missing")

	var signIn *SignInError
	if !errors.As(err, &signIn) || !strings.Contains(err.Error(), "invalid_client") {
		t.Errorf("error = %v, want a sign-in error that names invalid_client", err)
	}
}
