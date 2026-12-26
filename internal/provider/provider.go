// Package provider manages Subimage with Terraform.
package provider

import (
	"context"
	"fmt"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/subimagesec/terraform-provider-subimage/internal/client"
)

var _ provider.Provider = (*Provider)(nil)

type Provider struct {
	version string
}

type providerModel struct {
	Endpoint     types.String `tfsdk:"endpoint"`
	ClientID     types.String `tfsdk:"client_id"`
	ClientSecret types.String `tfsdk:"client_secret"`
	TokenURL     types.String `tfsdk:"token_url"`
}

func New(version string) func() provider.Provider {
	return func() provider.Provider { return &Provider{version: version} }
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
			"token_url": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Address that issues access tokens. Defaults to the `SUBIMAGE_TOKEN_URL` environment variable, and then to `" + client.DefaultTokenURL + "`. Change it only if Subimage gives you another address.",
			},
		},
	}
}

func (p *Provider) Configure(ctx context.Context, request provider.ConfigureRequest, response *provider.ConfigureResponse) {
	var model providerModel
	response.Diagnostics.Append(request.Config.Get(ctx, &model)...)
	if response.Diagnostics.HasError() {
		return
	}

	config := client.Config{UserAgent: "terraform-provider-subimage/" + p.version}
	for _, setting := range []struct {
		name, variable string
		value          types.String
		target         *string
		required       bool
	}{
		{"endpoint", "SUBIMAGE_ENDPOINT", model.Endpoint, &config.Endpoint, true},
		{"client_id", "SUBIMAGE_CLIENT_ID", model.ClientID, &config.ClientID, true},
		{"client_secret", "SUBIMAGE_CLIENT_SECRET", model.ClientSecret, &config.ClientSecret, true},
		{"token_url", "SUBIMAGE_TOKEN_URL", model.TokenURL, &config.TokenURL, false},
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
		if *setting.target == "" && setting.required {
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
	response.ResourceData = tenant
	response.DataSourceData = tenant
}

func (p *Provider) Resources(context.Context) []func() resource.Resource { return nil }

func (p *Provider) DataSources(context.Context) []func() datasource.DataSource { return nil }
