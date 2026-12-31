package provider

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/subimagesec/terraform-provider-subimage/internal/client"
)

func testTenant(t *testing.T, status int, body string) (*tenant, *atomic.Int32) {
	t.Helper()
	var requests atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /oauth2/token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"token","token_type":"bearer","expires_in":3600}`))
	})
	mux.HandleFunc("GET /api/", func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		// Subimage answers in plain text for a path that it doesn't have.
		if status != http.StatusNotFound {
			w.Header().Set("Content-Type", "application/json")
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	api, err := client.New(client.Config{Endpoint: server.URL, TokenURL: server.URL + "/oauth2/token", ClientID: "id", ClientSecret: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	return newTenant(api), &requests
}

func TestStateFromAnotherTenantIsRefused(t *testing.T) {
	tenant, _ := testTenant(t, 200, `{}`)

	for name, test := range map[string]struct {
		address types.String
		refused bool
	}{
		"same tenant":    {types.StringValue(tenant.Endpoint()), false},
		"import":         {types.StringNull(), false},
		"another tenant": {types.StringValue("https://other.example.com"), true},
	} {
		if got := tenant.checkState(test.address); got.HasError() != test.refused {
			t.Errorf("%s: %v, want refused: %t", name, got, test.refused)
		}
	}
}

func TestTenantWithTheListIsAccepted(t *testing.T) {
	tenant, _ := testTenant(t, 200, `{"items":[]}`)

	if got := tenant.checkVersion(context.Background(), "/api/credentials"); got.HasError() {
		t.Errorf("diagnostics = %v, want none", got)
	}
}

// Terraform reads many resources at once, and each one checks the version.
func TestVersionIsCheckedOnceForEachList(t *testing.T) {
	tenant, requests := testTenant(t, 200, `{"items":[]}`)

	var group sync.WaitGroup
	for range 10 {
		group.Go(func() { tenant.checkVersion(context.Background(), "/api/credentials") })
		group.Go(func() { tenant.checkVersion(context.Background(), "/api/configurations") })
	}
	group.Wait()
	tenant.checkVersion(context.Background(), "/api/credentials")

	if got := requests.Load(); got != 2 {
		t.Errorf("sent %d requests, want one for each of the 2 lists", got)
	}
}

func TestTenantWithoutTheListIsRefused(t *testing.T) {
	tenant, _ := testTenant(t, 404, "Not Found")

	got := tenant.checkVersion(context.Background(), "/api/credentials")

	if !got.HasError() || !strings.Contains(got[0].Summary(), "newer version") {
		t.Errorf("diagnostics = %v, want one that asks for a newer version", got)
	}
}

func TestProviderThatIsTooOldForTheTenantIsRefused(t *testing.T) {
	tenant, _ := testTenant(t, 410, `{"success":false,"error":"endpoint_retired","message":"GET /api/credentials was removed.","details":null}`)

	got := tenant.checkVersion(context.Background(), "/api/credentials")

	if !got.HasError() || got[0].Summary() != "The provider needs an upgrade" {
		t.Errorf("diagnostics = %v, want one that asks for an upgrade", got)
	}
}
