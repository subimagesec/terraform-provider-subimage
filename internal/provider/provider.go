// Package provider manages Subimage with Terraform.
package provider

import (
	"context"
	"fmt"
	"os"
	"sync/atomic"

	goversion "github.com/hashicorp/go-version"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/subimagesec/terraform-provider-subimage/internal/client"
)

var _ provider.Provider = (*Provider)(nil)

// Version 1.11 is the first one with write-only arguments, which keep a secret out of
// the state. CI also runs the tests on it.
var oldestTerraform = goversion.Must(goversion.NewVersion("1.11"))

type Provider struct {
	version string
	// tenant is nil until Terraform configures the provider.
	tenant atomic.Pointer[tenant]
}

type providerModel struct {
	Endpoint     types.String `tfsdk:"endpoint"`
	ClientID     types.String `tfsdk:"client_id"`
	ClientSecret types.String `tfsdk:"client_secret"`
}

func (p *Provider) Metadata(_ context.Context, _ provider.MetadataRequest, response *provider.MetadataResponse) {
	response.TypeName = "subimage"
	response.Version = p.version
}

func (p *Provider) Schema(_ context.Context, _ provider.SchemaRequest, response *provider.SchemaResponse) {
	response.Schema = schema.Schema{
		MarkdownDescription: "Manage [Subimage](https://subimage.io) with Terraform.",
		Attributes: map[string]schema.Attribute{
			"endpoint": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Address of your tenant, such as `https://example.subimage.io`. Defaults to the `SUBIMAGE_ENDPOINT` environment variable.",
			},
			"client_id": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Client ID of a Subimage API client. Defaults to the `SUBIMAGE_CLIENT_ID` environment variable.",
			},
			"client_secret": schema.StringAttribute{
				Optional:            true,
				Sensitive:           true,
				MarkdownDescription: "Client secret of the API client. Defaults to the `SUBIMAGE_CLIENT_SECRET` environment variable, which keeps the secret out of your configuration.",
			},
		},
	}
}

// warnAboutTerraform only warns, because the plugin framework advises against limiting
// a provider by the version of Terraform.
func warnAboutTerraform(running string) diag.Diagnostics {
	version, err := goversion.NewVersion(running)
	if err != nil || version.Core().GreaterThanOrEqual(oldestTerraform) {
		return nil
	}
	return diag.Diagnostics{diag.NewWarningDiagnostic("This version of Terraform isn't supported",
		fmt.Sprintf("You run Terraform %s. The Subimage provider supports Terraform %s and later, and isn't tested on older versions. Upgrade Terraform.", running, oldestTerraform.Original()))}
}

func (p *Provider) Configure(ctx context.Context, request provider.ConfigureRequest, response *provider.ConfigureResponse) {
	response.Diagnostics.Append(warnAboutTerraform(request.TerraformVersion)...)
	var model providerModel
	response.Diagnostics.Append(request.Config.Get(ctx, &model)...)
	if response.Diagnostics.HasError() {
		return
	}

	config := client.Config{
		UserAgent: "terraform-provider-subimage/" + p.version,
		// The client secret goes to this address. It isn't a setting in the provider
		// block, where a pull request could change it.
		TokenURL: os.Getenv("SUBIMAGE_TOKEN_URL"),
	}
	for _, setting := range []struct {
		name, variable string
		value          types.String
		target         *string
	}{
		{"endpoint", "SUBIMAGE_ENDPOINT", model.Endpoint, &config.Endpoint},
		{"client_id", "SUBIMAGE_CLIENT_ID", model.ClientID, &config.ClientID},
		{"client_secret", "SUBIMAGE_CLIENT_SECRET", model.ClientSecret, &config.ClientSecret},
	} {
		if setting.value.IsUnknown() {
			response.Diagnostics.AddAttributeError(path.Root(setting.name), "Value isn't known yet",
				fmt.Sprintf("The provider needs %s before it can plan. Use a value that doesn't depend on a resource in the same apply, or set the %s environment variable.", setting.name, setting.variable))
			continue
		}
		*setting.target = setting.value.ValueString()
		if *setting.target == "" {
			*setting.target = os.Getenv(setting.variable)
		}
		if *setting.target == "" {
			response.Diagnostics.AddAttributeError(path.Root(setting.name), "Missing "+setting.name,
				fmt.Sprintf("Set %s in the provider block, or set the %s environment variable.", setting.name, setting.variable))
		}
	}
	if response.Diagnostics.HasError() {
		return
	}

	api, err := client.New(config)
	if err != nil {
		response.Diagnostics.AddError("Can't configure the Subimage provider", err.Error())
		return
	}
	tenant := newTenant(api)
	p.tenant.Store(tenant)
	response.ResourceData = tenant
	response.DataSourceData = tenant
}

func (p *Provider) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		newCustomRuleResource,
		newOutpostIdentityResource,
		newOutpostResource,
		newConfigurationResource,
		newCredentialResource,
		newCredentialVerificationResource,
	}
}

func (p *Provider) DataSources(context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		newCredentialDataSource,
		newCredentialSetupDataSource,
	}
}
