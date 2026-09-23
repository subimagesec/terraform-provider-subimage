package provider

import (
	"context"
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
	BaseURL      types.String `tfsdk:"base_url"`
	AuthURL      types.String `tfsdk:"auth_url"`
	ClientID     types.String `tfsdk:"client_id"`
	ClientSecret types.String `tfsdk:"client_secret"`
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
		MarkdownDescription: "Manage SubImage configuration through its public REST API using WorkOS machine-to-machine credentials.",
		Attributes: map[string]schema.Attribute{
			"base_url": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Tenant origin, for example `https://example.subimage.io`, without `/api`. May be set with `SUBIMAGE_BASE_URL`; one of the two is required. HTTPS is required except on loopback for local development.",
			},
			"auth_url": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "WorkOS AuthKit origin. Uses `SUBIMAGE_AUTH_URL` when omitted, then defaults to `https://auth.subimage.io`. The token endpoint is `/oauth2/token` on this origin.",
			},
			"client_id": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "M2M application client ID. May be set with `SUBIMAGE_CLIENT_ID`; one of the two is required. Custom-rule writes require an operator or admin application in the target tenant.",
			},
			"client_secret": schema.StringAttribute{
				Optional: true, Sensitive: true,
				MarkdownDescription: "M2M application secret. Prefer `SUBIMAGE_CLIENT_SECRET` instead of storing it in Terraform configuration. One of the two is required.",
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
	config := client.Config{Version: p.version}
	values := []struct {
		name, env, fallback string
		value               types.String
		target              *string
	}{
		{"base_url", "SUBIMAGE_BASE_URL", "", model.BaseURL, &config.BaseURL},
		{"auth_url", "SUBIMAGE_AUTH_URL", client.DefaultAuthURL, model.AuthURL, &config.AuthURL},
		{"client_id", "SUBIMAGE_CLIENT_ID", "", model.ClientID, &config.ClientID},
		{"client_secret", "SUBIMAGE_CLIENT_SECRET", "", model.ClientSecret, &config.ClientSecret},
	}
	for _, setting := range values {
		if setting.value.IsUnknown() {
			response.Diagnostics.AddAttributeError(path.Root(setting.name), "Unknown provider configuration", "Configure this value before applying resources; values computed by resources in the same apply are not supported.")
			continue
		}
		value := setting.value.ValueString()
		if setting.value.IsNull() {
			value = os.Getenv(setting.env)
			if value == "" {
				value = setting.fallback
			}
		}
		if value == "" {
			response.Diagnostics.AddAttributeError(path.Root(setting.name), "Missing provider configuration", "Set "+setting.name+" or the "+setting.env+" environment variable.")
		}
		*setting.target = value
	}
	if response.Diagnostics.HasError() {
		return
	}
	api, err := client.New(config)
	if err != nil {
		response.Diagnostics.AddError("Invalid provider configuration", err.Error())
		return
	}
	response.ResourceData = api
}

func (p *Provider) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{NewCustomRuleResource}
}

func (p *Provider) DataSources(context.Context) []func() datasource.DataSource { return nil }
