package provider

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/subimagesec/terraform-provider-subimage/internal/client/api"
)

var _ datasource.DataSourceWithConfigure = (*credentialSetupDataSource)(nil)

type credentialSetupDataSource struct {
	tenant *tenant
}

func newCredentialSetupDataSource() datasource.DataSource { return &credentialSetupDataSource{} }

type credentialSetupModel struct {
	Type         types.String `tfsdk:"type"`
	Settings     types.Map    `tfsdk:"settings"`
	Values       types.Map    `tfsdk:"values"`
	Uses         types.Map    `tfsdk:"uses"`
	Missing      types.String `tfsdk:"missing"`
	Instructions types.String `tfsdk:"instructions"`
}

func (d *credentialSetupDataSource) Metadata(_ context.Context, request datasource.MetadataRequest, response *datasource.MetadataResponse) {
	response.TypeName = request.ProviderTypeName + "_credential_setup"
}

func (d *credentialSetupDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, response *datasource.SchemaResponse) {
	response.Schema = schema.Schema{
		MarkdownDescription: "What you need to set up a credential type at its provider, such as the principal and the external ID for the trust policy of an AWS role.\n\n" +
			"The API client needs the viewer role.\n\n" +
			"The external ID of an `aws.secrets_role` isn't here, because Subimage makes a new one for each credential. Read it from the `computed` attribute of the `subimage_credential`.",
		Attributes: map[string]schema.Attribute{
			"type": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Type of the credential, such as `aws.scan_role`.",
			},
			"settings": schema.MapAttribute{
				Optional:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "Settings that the values depend on. For `aws.bucket_role`, give its `purpose`.",
			},
			"values": schema.MapAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "The values, by their key. An AWS role has `role_name` and `trusted_principal`, or `google_audience` instead of the principal if your tenant signs in to AWS as a Google identity. `aws.bucket_role` also has `external_id`.",
			},
			"uses": schema.MapAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "Where each value goes at the provider, by the value's key.",
			},
			"missing": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Why Subimage can't give some of the values. It's null when nothing is missing.",
			},
			"instructions": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Instructions for the type, in Markdown.",
			},
		},
	}
}

func (d *credentialSetupDataSource) Configure(_ context.Context, request datasource.ConfigureRequest, _ *datasource.ConfigureResponse) {
	d.tenant, _ = request.ProviderData.(*tenant)
}

func (d *credentialSetupDataSource) Read(ctx context.Context, request datasource.ReadRequest, response *datasource.ReadResponse) {
	var model credentialSetupModel
	response.Diagnostics.Append(request.Config.Get(ctx, &model)...)
	response.Diagnostics.Append(d.tenant.checkVersion(ctx, credentialList)...)
	if response.Diagnostics.HasError() {
		return
	}
	credentialType, diagnostics := d.tenant.credentialType(ctx, model.Type.ValueString())
	response.Diagnostics.Append(diagnostics...)
	if response.Diagnostics.HasError() {
		return
	}
	setup, err := d.tenant.CredentialsGetCredentialSetupWithResponse(ctx, credentialType.Id)
	if err == nil && setup.JSON200 == nil {
		err = errCredentialAnswer
	}
	if err != nil {
		response.Diagnostics.AddError("Can't read the setup values", err.Error())
		return
	}

	given := map[string]string{}
	for name, value := range model.Settings.Elements() {
		if value, ok := value.(types.String); ok && !value.IsNull() {
			given[name] = value.ValueString()
		}
	}
	var all []api.SetupValue
	if setup.JSON200.Values != nil {
		all = *setup.JSON200.Values
	}
	values, uses, problem := credentialSetupValues(all, given)
	if problem != "" {
		response.Diagnostics.AddAttributeError(path.Root("settings"), "Can't choose the setup values", credentialType.Id+problem)
		return
	}
	model.Values = types.MapValueMust(types.StringType, values)
	model.Uses = types.MapValueMust(types.StringType, uses)
	model.Missing = credentialText(setup.JSON200.Missing)
	model.Instructions = credentialText(credentialType.Setup)
	if !model.Missing.IsNull() {
		response.Diagnostics.AddWarning("Some setup values are missing", model.Missing.ValueString())
	}
	response.Diagnostics.Append(response.State.Set(ctx, &model)...)
}

// credentialSetupValues picks the values that apply to a credential with these settings. It
// returns a problem when it can't choose between two values with the same key, or
// when nothing depends on a setting that was given, or on its value.
func credentialSetupValues(all []api.SetupValue, given map[string]string) (values, uses map[string]attr.Value, problem string) {
	choices := map[string][]string{}
	for _, value := range all {
		if value.When != nil {
			for setting, choice := range *value.When {
				if !slices.Contains(choices[setting], choice) {
					choices[setting] = append(choices[setting], choice)
				}
			}
		}
	}
	for _, setting := range slices.Sorted(maps.Keys(given)) {
		if len(choices[setting]) == 0 {
			return nil, nil, fmt.Sprintf(" has no value that depends on %s. Remove it.", setting)
		}
		if !slices.Contains(choices[setting], given[setting]) {
			return nil, nil, fmt.Sprintf(" has no value for this %s. Use one of: %s.", setting, strings.Join(choices[setting], ", "))
		}
	}
	values, uses = map[string]attr.Value{}, map[string]attr.Value{}
	for _, value := range all {
		// A setting is missing only if no other setting rules the value out.
		applies, missing := true, []string{}
		if value.When != nil {
			for setting, choice := range *value.When {
				if chosen, exists := given[setting]; !exists {
					missing = append(missing, setting)
				} else if chosen != choice {
					applies = false
				}
			}
		}
		if !applies {
			continue
		}
		if len(missing) > 0 {
			setting := slices.Min(missing)
			return nil, nil, fmt.Sprintf(" has values that depend on %s. Set settings = { %s = \"...\" } to one of: %s.", setting, setting, strings.Join(choices[setting], ", "))
		}
		if _, exists := values[value.Key]; exists {
			return nil, nil, fmt.Sprintf(" has two values for %s, so Terraform can't choose one. Ask Subimage support.", value.Key)
		}
		values[value.Key], uses[value.Key] = types.StringValue(value.Value), types.StringValue(value.Use)
	}
	return values, uses, ""
}
