package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/acctest"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	"github.com/subimagesec/terraform-provider-subimage/internal/client"
)

// These tests send the same requests to the fake and to a real tenant, and want the
// same answers. The fake always runs. The tenant runs with TF_ACC=1, and comes from
// the SUBIMAGE_ variables.
//
// They make identities, outposts, and one configuration that is off, all with names
// that start with tf-acc-, and delete them again. Nothing that they make runs. A
// message has the names and the types of an answer's fields, and never their values.

const (
	outpostJSONType = "application/json"

	identityShape = "{audience:string created_at:string id:string issuer:string name:string subject:string tag:string}"
	clusterShape  = "{created_at:string hostname:string outpost_id:string target:{kind:string name:string} updated_at:string}"
	deletedShape  = "{error:null message:string success:boolean}"
	refusalShape  = "{details:null error:string message:string success:boolean}"
	invalidShape  = "{details:{errors:[{loc:[string] msg:string type:string}]} error:string message:string success:boolean}"

	// Its discovery document is public. GitHub never signs a token with this subject,
	// so nothing can sign in with the identities.
	publicIssuer = "https://token.actions.githubusercontent.com"
	nobody       = "system:serviceaccount:subimage-outpost:subimage-outpost"
)

func TestAccFakeMatchesSubimageIdentities(t *testing.T) {
	onOutpostFakeAndTenant(t, func(t *testing.T, subimage *outpostContract) {
		name := outpostAccName()
		identity := outpostJSON{"name": name, "issuer": publicIssuer + "/", "subject": nobody}

		created := subimage.wants(t, "POST", "/api/outposts/identities", identity, outpostReply{201, outpostJSONType, "", identityShape})
		wantField(t, created, "name", name)
		wantField(t, created, "issuer", publicIssuer)
		wantField(t, created, "subject", nobody)
		one := "/api/outposts/identities/" + itemID(t, created)

		subimage.wants(t, "GET", one, nil, outpostReply{200, outpostJSONType, "", identityShape})
		subimage.wants(t, "GET", "/api/outposts/identities", nil, outpostReply{200, outpostJSONType, "", "{identities:[" + identityShape + "] items:[" + identityShape + "]}"})
		subimage.wants(t, "POST", "/api/outposts/identities", identity, outpostReply{409, outpostJSONType, "name_taken", refusalShape})
		subimage.wants(t, "DELETE", one, nil, outpostReply{200, outpostJSONType, "", deletedShape})
		subimage.wants(t, "GET", one, nil, outpostReply{404, outpostJSONType, "outpost_identity_not_found", refusalShape})
		subimage.wants(t, "DELETE", one, nil, outpostReply{200, outpostJSONType, "", deletedShape})
	})
}

func TestAccFakeMatchesSubimageIdentityThatNeverExisted(t *testing.T) {
	onOutpostFakeAndTenant(t, func(t *testing.T, subimage *outpostContract) {
		// Only the read. Subimage answers a delete of such an ID with 502, which Terraform
		// never sends, because it deletes only what it made or read.
		subimage.wants(t, "GET", "/api/outposts/identities/tf-acc-missing", nil, outpostReply{404, outpostJSONType, "outpost_identity_not_found", refusalShape})
	})
}

func TestAccFakeMatchesSubimageRefusedIdentities(t *testing.T) {
	invalid := outpostReply{422, outpostJSONType, "invalid_input", invalidShape}
	badIssuer := outpostReply{422, outpostJSONType, "issuer_invalid", refusalShape}
	for name, test := range map[string]struct {
		identity outpostJSON
		want     outpostReply
	}{
		"capital letter in the name": {outpostJSON{"name": "tf-acc-A", "issuer": publicIssuer, "subject": nobody}, invalid},
		"name of 41 characters":      {outpostJSON{"name": "tf-acc-" + strings.Repeat("a", 34), "issuer": publicIssuer, "subject": nobody}, invalid},
		"wildcard in the subject":    {outpostJSON{"name": "tf-acc-refused", "issuer": publicIssuer, "subject": "system:*"}, invalid},
		"issuer of 501 characters":   {outpostJSON{"name": "tf-acc-refused", "issuer": "https://example.com/" + strings.Repeat("a", 481), "subject": nobody}, invalid},
		"issuer without encryption":  {outpostJSON{"name": "tf-acc-refused", "issuer": "http://token.actions.githubusercontent.com", "subject": nobody}, badIssuer},
		"wildcard in the issuer":     {outpostJSON{"name": "tf-acc-refused", "issuer": publicIssuer + "/*", "subject": nobody}, badIssuer},
		"issuer that doesn't exist":  {outpostJSON{"name": "tf-acc-refused", "issuer": "https://tf-acc.invalid", "subject": nobody}, outpostReply{422, outpostJSONType, "issuer_unreachable", refusalShape}},
	} {
		t.Run(name, func(t *testing.T) {
			onOutpostFakeAndTenant(t, func(t *testing.T, subimage *outpostContract) {
				subimage.wants(t, "POST", "/api/outposts/identities", test.identity, test.want)
			})
		})
	}
}

func TestAccFakeMatchesSubimageOutposts(t *testing.T) {
	onOutpostFakeAndTenant(t, func(t *testing.T, subimage *outpostContract) {
		name := outpostAccName()
		cluster := outpostJSON{"kind": "self_managed_cluster", "name": name}

		created := subimage.wants(t, "POST", "/api/configurations/outposts", outpostJSON{"hostname": name + ".tail1234.ts.net", "target": cluster}, outpostReply{201, outpostJSONType, "", clusterShape})
		wantField(t, created, "hostname", name)
		one := "/api/configurations/outposts/" + itemID(t, created)

		subimage.wants(t, "GET", one, nil, outpostReply{200, outpostJSONType, "", clusterShape})
		subimage.wants(t, "GET", "/api/configurations/outposts?limit=100", nil, outpostReply{200, outpostJSONType, "", "{items:[" + clusterShape + "] limit:number offset:number total_count:number}"})
		subimage.wants(t, "GET", "/api/configurations/outposts/setup", nil, outpostReply{200, outpostJSONType, "", "{environment:string proxy_target:null tenant_id:string}"})

		renamed := subimage.wants(t, "PUT", one, outpostJSON{"hostname": name + "-2"}, outpostReply{200, outpostJSONType, "", clusterShape})
		wantField(t, renamed, "hostname", name+"-2")
		wantField(t, renamed["target"].(outpostJSON), "name", name)
		moved := subimage.wants(t, "PUT", one, outpostJSON{"hostname": name + "-2", "target": outpostJSON{"kind": "self_managed_cluster", "name": name + "-2"}}, outpostReply{200, outpostJSONType, "", clusterShape})
		wantField(t, moved["target"].(outpostJSON), "name", name+"-2")

		subimage.wants(t, "DELETE", one+"?keep_identity=true", nil, outpostReply{200, outpostJSONType, "", deletedShape})
		subimage.wants(t, "GET", one, nil, outpostReply{404, outpostJSONType, "not_found", refusalShape})
		subimage.wants(t, "PUT", one, outpostJSON{"hostname": name}, outpostReply{404, outpostJSONType, "not_found", refusalShape})
		subimage.wants(t, "DELETE", one+"?keep_identity=true", nil, outpostReply{404, outpostJSONType, "not_found", refusalShape})
	})
}

func TestAccFakeMatchesSubimageTargets(t *testing.T) {
	outpost := func(target string) string {
		return "{created_at:string hostname:string outpost_id:string target:" + target + " updated_at:string}"
	}
	name := outpostAccName()
	for kind, test := range map[string]struct {
		target outpostJSON
		shape  string
	}{
		"server":               {outpostJSON{"kind": "server", "url": "https://tf-acc.example.com:8443"}, outpost("{kind:string url:string}")},
		"server without a URL": {outpostJSON{"kind": "server"}, outpost("{kind:string url:null}")},
		"EKS cluster":          {outpostJSON{"kind": "eks_cluster", "arn": "arn:aws:eks:us-east-1:123456789012:cluster/" + name}, outpost("{arn:string kind:string}")},
		"GKE cluster":          {outpostJSON{"kind": "gke_cluster", "resource_name": "projects/tf-acc/locations/us-central1/clusters/" + name}, outpost("{kind:string resource_name:string}")},
		"AKS cluster":          {outpostJSON{"kind": "aks_cluster", "resource_id": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/tf-acc/providers/Microsoft.ContainerService/managedClusters/" + name}, outpost("{kind:string resource_id:string}")},
	} {
		t.Run(kind, func(t *testing.T) {
			onOutpostFakeAndTenant(t, func(t *testing.T, subimage *outpostContract) {
				subimage.wants(t, "POST", "/api/configurations/outposts", outpostJSON{"hostname": name, "target": test.target}, outpostReply{201, outpostJSONType, "", test.shape})
			})
		})
	}
}

func TestAccFakeMatchesSubimageRefusedOutposts(t *testing.T) {
	onOutpostFakeAndTenant(t, func(t *testing.T, subimage *outpostContract) {
		name := outpostAccName()
		cluster, server := outpostJSON{"kind": "self_managed_cluster", "name": name}, outpostJSON{"kind": "server"}
		subimage.wants(t, "POST", "/api/configurations/outposts", outpostJSON{"hostname": name, "target": cluster}, outpostReply{201, outpostJSONType, "", clusterShape})
		aks := "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/tf-acc/providers/Microsoft.ContainerService/managedClusters/" + name
		subimage.wants(t, "POST", "/api/configurations/outposts", outpostJSON{"hostname": name + "-aks", "target": outpostJSON{"kind": "aks_cluster", "resource_id": aks}},
			outpostReply{201, outpostJSONType, "", "{created_at:string hostname:string outpost_id:string target:{kind:string resource_id:string} updated_at:string}"})

		for problem, test := range map[string]struct {
			outpost outpostJSON
			want    outpostReply
		}{
			"no target":              {outpostJSON{"hostname": name + "-2"}, outpostReply{422, outpostJSONType, "outpost_target_missing", refusalShape}},
			"unknown kind":           {outpostJSON{"hostname": name + "-2", "target": outpostJSON{"kind": "vm"}}, outpostReply{422, outpostJSONType, "invalid_input", invalidShape}},
			"AKS cluster without ID": {outpostJSON{"hostname": name + "-2", "target": outpostJSON{"kind": "aks_cluster"}}, outpostReply{422, outpostJSONType, "invalid_input", invalidShape}},
			"target that is a text":  {outpostJSON{"hostname": name + "-2", "target": "server"}, outpostReply{422, outpostJSONType, "invalid_input", invalidShape}},
			"hyphen before the name": {outpostJSON{"hostname": "-" + name, "target": server}, outpostReply{422, outpostJSONType, "invalid_input", invalidShape}},
			"hostname that is taken": {outpostJSON{"hostname": name, "target": server}, outpostReply{409, outpostJSONType, "outpost_exists", refusalShape}},
			"cluster that has one":   {outpostJSON{"hostname": name + "-2", "target": cluster}, outpostReply{409, outpostJSONType, "outpost_target_taken", refusalShape}},
			"AKS cluster that has one, in lowercase": {
				outpostJSON{"hostname": name + "-2", "target": outpostJSON{"kind": "aks_cluster", "resource_id": strings.ToLower(aks)}},
				outpostReply{409, outpostJSONType, "outpost_target_taken", refusalShape},
			},
			"both of them at once": {outpostJSON{"hostname": name, "target": cluster}, outpostReply{409, outpostJSONType, "outpost_target_taken", refusalShape}},
		} {
			t.Run(problem, func(t *testing.T) {
				subimage.wants(t, "POST", "/api/configurations/outposts", test.outpost, test.want)
			})
		}
	})
}

func TestAccFakeMatchesSubimageOutpostInUse(t *testing.T) {
	onOutpostFakeAndTenant(t, func(t *testing.T, subimage *outpostContract) {
		name := outpostAccName()
		created := subimage.wants(t, "POST", "/api/configurations/outposts", outpostJSON{"hostname": name, "target": outpostJSON{"kind": "server"}},
			outpostReply{201, outpostJSONType, "", "{created_at:string hostname:string outpost_id:string target:{kind:string url:null} updated_at:string}"})
		one := "/api/configurations/outposts/" + itemID(t, created)
		subimage.makes(t, "/api/configurations", outpostJSON{"type_id": "jamf.tenant", "enabled": false, "outpost_id": itemID(t, created)})

		cluster := outpostJSON{"kind": "self_managed_cluster", "name": name}
		subimage.wants(t, "PUT", one, outpostJSON{"hostname": name, "target": cluster}, outpostReply{409, outpostJSONType, "outpost_in_use", refusalShape})
		subimage.wants(t, "DELETE", one+"?keep_identity=true", nil, outpostReply{409, outpostJSONType, "outpost_in_use", refusalShape})
		renamed := subimage.wants(t, "PUT", one, outpostJSON{"hostname": name + "-2"},
			outpostReply{200, outpostJSONType, "", "{created_at:string hostname:string outpost_id:string target:{kind:string url:null} updated_at:string}"})
		wantField(t, renamed, "hostname", name+"-2")
	})
}

func TestAccFakeMatchesSubimageOutpostWithIdentity(t *testing.T) {
	for name, test := range map[string]struct {
		query    string
		identity outpostReply
	}{
		"keep_identity":         {"?keep_identity=true", outpostReply{200, outpostJSONType, "", identityShape}},
		"without keep_identity": {"", outpostReply{404, outpostJSONType, "outpost_identity_not_found", refusalShape}},
	} {
		t.Run(name, func(t *testing.T) {
			onOutpostFakeAndTenant(t, func(t *testing.T, subimage *outpostContract) {
				name := outpostAccName()
				setup := subimage.wants(t, "GET", "/api/configurations/outposts/setup", nil, outpostReply{200, outpostJSONType, "", "{environment:string proxy_target:null tenant_id:string}"})
				identity := subimage.wants(t, "POST", "/api/outposts/identities", outpostJSON{"name": name, "issuer": publicIssuer, "subject": nobody}, outpostReply{201, outpostJSONType, "", identityShape})
				outpost := subimage.wants(t, "POST", "/api/configurations/outposts",
					outpostJSON{"hostname": fmt.Sprintf("%s-%s-outpost", setup["tenant_id"], name), "target": outpostJSON{"kind": "self_managed_cluster", "name": name}},
					outpostReply{201, outpostJSONType, "", clusterShape})
				one := "/api/configurations/outposts/" + itemID(t, outpost)

				subimage.wants(t, "PUT", one, outpostJSON{"hostname": name}, outpostReply{409, outpostJSONType, "outpost_has_identity", refusalShape})
				subimage.wants(t, "DELETE", one+test.query, nil, outpostReply{200, outpostJSONType, "", deletedShape})
				subimage.wants(t, "GET", "/api/outposts/identities/"+itemID(t, identity), nil, test.identity)
			})
		})
	}
}

func TestAccFakeMatchesSubimageRepeatedCreates(t *testing.T) {
	name := outpostAccName()
	for path, test := range map[string]struct {
		item, other outpostJSON
		shape       string
	}{
		"/api/outposts/identities": {
			outpostJSON{"name": name, "issuer": publicIssuer, "subject": nobody},
			outpostJSON{"name": name + "-2", "issuer": publicIssuer, "subject": nobody},
			identityShape,
		},
		"/api/configurations/outposts": {
			outpostJSON{"hostname": name, "target": outpostJSON{"kind": "self_managed_cluster", "name": name}},
			outpostJSON{"hostname": name + "-2", "target": outpostJSON{"kind": "self_managed_cluster", "name": name}},
			clusterShape,
		},
	} {
		t.Run(path, func(t *testing.T) {
			onOutpostFakeAndTenant(t, func(t *testing.T, subimage *outpostContract) {
				subimage.key = *client.NewIdempotencyKey()
				first := subimage.wants(t, "POST", path, test.item, outpostReply{201, outpostJSONType, "", test.shape})
				again := subimage.wants(t, "POST", path, test.item, outpostReply{201, outpostJSONType, "", test.shape})
				if itemID(t, again) != itemID(t, first) {
					t.Error("the same key made a second item")
				}
				subimage.wants(t, "POST", path, test.other, outpostReply{422, outpostJSONType, "idempotency_key_reused", refusalShape})
				subimage.wants(t, "DELETE", path+"/"+itemID(t, first), nil, outpostReply{200, outpostJSONType, "", deletedShape})
				subimage.wants(t, "POST", path, test.item, outpostReply{409, outpostJSONType, "idempotency_item_missing", refusalShape})
				subimage.key = "too-short"
				subimage.wants(t, "POST", path, test.item, outpostReply{422, outpostJSONType, "invalid_input", invalidShape})
			})
		})
	}
}

func TestAccFakeMatchesSubimageUnknownRoute(t *testing.T) {
	onOutpostFakeAndTenant(t, func(t *testing.T, subimage *outpostContract) {
		subimage.wants(t, "GET", "/api/tf-acc-unknown", nil, outpostReply{404, "text/plain", "", "not JSON"})
	})
}

// outpostReply is what a request gets. shape has the names and the types of the fields.
type outpostReply struct {
	status      int
	contentType string
	code        string
	shape       string
}

// outpostContract is the fake or a tenant.
type outpostContract struct {
	endpoint string
	http     *http.Client
	// key is the Idempotency-Key of each create, if it's set.
	key string
	// mine has the IDs of the items that the test made. Everything else in a list
	// belongs to the tenant.
	mine map[string]bool
}

func onOutpostFakeAndTenant(t *testing.T, test func(*testing.T, *outpostContract)) {
	t.Run("fake", func(t *testing.T) {
		fake := newOutpostAPI(t)
		test(t, newOutpostContract(t, fake.URL, clientcredentials.Config{TokenURL: fake.URL + "/oauth2/token", ClientID: "id", ClientSecret: "secret"}))
	})
	if os.Getenv("TF_ACC") == "" {
		return
	}
	t.Run("tenant", func(t *testing.T) {
		signIn := clientcredentials.Config{TokenURL: os.Getenv("SUBIMAGE_TOKEN_URL"), ClientID: os.Getenv("SUBIMAGE_CLIENT_ID"), ClientSecret: os.Getenv("SUBIMAGE_CLIENT_SECRET")}
		if signIn.TokenURL == "" {
			signIn.TokenURL = client.DefaultTokenURL
		}
		test(t, newOutpostContract(t, strings.TrimRight(os.Getenv("SUBIMAGE_ENDPOINT"), "/"), signIn))
	})
}

func newOutpostContract(t *testing.T, endpoint string, signIn clientcredentials.Config) *outpostContract {
	t.Helper()
	httpClient := &http.Client{
		Timeout: time.Minute,
		// A redirect would send the client secret or the access token to another address.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	signIn.AuthStyle = oauth2.AuthStyleInParams
	token, err := signIn.Token(context.WithValue(t.Context(), oauth2.HTTPClient, httpClient))
	if err != nil {
		t.Fatalf("can't sign in: %T", err)
	}
	// The cleanup sends requests too, when t.Context has ended, so they use the token itself.
	httpClient.Transport = outpostToken(token.AccessToken)
	return &outpostContract{endpoint: endpoint, http: httpClient, mine: map[string]bool{}}
}

type outpostToken string

func (b outpostToken) RoundTrip(request *http.Request) (*http.Response, error) {
	request.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(request)
}

// wants sends a request, compares the answer, and returns the item in it.
func (c *outpostContract) wants(t *testing.T, method, path string, body outpostJSON, want outpostReply) outpostJSON {
	t.Helper()
	got, item := c.send(t, method, path, body)
	if got != want {
		t.Errorf("%s %s:\n got %+v\nwant %+v", method, c.hideIDs(path), got, want)
	}
	return item
}

// makes creates something that the provider doesn't manage, so its answer isn't part
// of what the fake has to match.
func (c *outpostContract) makes(t *testing.T, path string, body outpostJSON) {
	t.Helper()
	if got, _ := c.send(t, "POST", path, body); got.status != 201 {
		t.Fatalf("POST %s: status %d, %s", path, got.status, got.code)
	}
}

func (c *outpostContract) send(t *testing.T, method, path string, body outpostJSON) (outpostReply, outpostJSON) {
	t.Helper()
	var content bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&content).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	request, err := http.NewRequest(method, c.endpoint+path, &content)
	if err != nil {
		t.Fatalf("%s %s: SUBIMAGE_ENDPOINT isn't an address", method, c.hideIDs(path))
	}
	if body != nil {
		request.Header.Set("Content-Type", outpostJSONType)
	}
	if method == "POST" && c.key != "" {
		request.Header.Set("Idempotency-Key", c.key)
	}
	response, err := c.http.Do(request)
	if err != nil {
		// The error has the tenant's address in it.
		t.Fatalf("%s %s: no answer. Look for items whose names start with tf-acc-, and delete them", method, c.hideIDs(path))
	}
	defer response.Body.Close()

	contentType, _, _ := strings.Cut(response.Header.Get("Content-Type"), ";")
	got := outpostReply{status: response.StatusCode, contentType: contentType, shape: "not JSON"}
	var item outpostJSON
	if json.NewDecoder(response.Body).Decode(&item) != nil {
		return got, nil
	}
	if made := ownID(item); response.StatusCode == http.StatusCreated && made != "" && !c.mine[made] {
		c.mine[made] = true
		t.Cleanup(func() { c.remove(t, strings.TrimSuffix(path, "/")+"/"+made) })
	}
	if response.StatusCode >= 400 {
		got.code, _ = item["error"].(string)
	}
	got.shape = outpostShape(c.onlyMine(item))
	return got, item
}

func (c *outpostContract) remove(t *testing.T, path string) {
	if got, _ := c.send(t, "DELETE", path, nil); got.status != http.StatusOK && got.status != http.StatusNotFound {
		t.Errorf("DELETE %s: status %d, %s. Delete the items whose names start with tf-acc-", c.hideIDs(path), got.status, got.code)
	}
}

// onlyMine leaves the tenant's own items out of a list.
func (c *outpostContract) onlyMine(item outpostJSON) outpostJSON {
	kept := maps.Clone(item)
	for name, value := range item {
		if list, ok := value.([]any); ok {
			kept[name] = slices.DeleteFunc(slices.Clone(list), func(entry any) bool {
				listed, _ := entry.(outpostJSON)
				return !c.mine[ownID(listed)]
			})
		}
	}
	return kept
}

func (c *outpostContract) hideIDs(path string) string {
	for made := range c.mine {
		path = strings.ReplaceAll(path, made, "{id}")
	}
	return path
}

func ownID(item outpostJSON) string {
	// A configuration has the ID of its outpost too, so its own goes first.
	for _, field := range []string{"id", "configuration_id", "outpost_id"} {
		if value, ok := item[field].(string); ok {
			return value
		}
	}
	return ""
}

func itemID(t *testing.T, item outpostJSON) string {
	t.Helper()
	if ownID(item) == "" {
		t.Fatal("the answer has no ID")
	}
	return ownID(item)
}

func wantField(t *testing.T, item outpostJSON, field, want string) {
	t.Helper()
	if item[field] != want {
		t.Errorf("%s isn't %q", field, want)
	}
}

func outpostAccName() string { return "tf-acc-" + acctest.RandString(10) }

func outpostShape(value any) string {
	switch value := value.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case float64:
		return "number"
	case string:
		return "string"
	case []any:
		var shapes []string
		for _, entry := range value {
			shapes = append(shapes, outpostShape(entry))
		}
		slices.Sort(shapes)
		return "[" + strings.Join(slices.Compact(shapes), "|") + "]"
	case outpostJSON:
		var fields []string
		for _, name := range slices.Sorted(maps.Keys(value)) {
			fields = append(fields, name+":"+outpostShape(value[name]))
		}
		return "{" + strings.Join(fields, " ") + "}"
	}
	return "unknown"
}
