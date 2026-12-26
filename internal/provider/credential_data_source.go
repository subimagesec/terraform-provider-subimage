package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/subimagesec/terraform-provider-subimage/internal/client"
	"github.com/subimagesec/terraform-provider-subimage/internal/client/api"
)

var (
	_ datasource.DataSourceWithConfigure      = (*credentialDataSource)(nil)
	_ datasource.DataSourceWithValidateConfig = (*credentialDataSource)(nil)
)

type credentialDataSource struct {
	tenant *tenant
}

func newCredentialDataSource() datasource.DataSource { return &credentialDataSource{} }

type credentialDataModel struct {
	ID        types.String  `tfsdk:"id"`
	Type      types.String  `tfsdk:"type"`
	Name      types.String  `tfsdk:"name"`
	Settings  types.Dynamic `tfsdk:"settings"`
	Computed  types.Dynamic `tfsdk:"computed"`
	SecretRef types.Object  `tfsdk:"secret_ref"`
	Status    types.String  `tfsdk:"status"`
}

func (d *credentialDataSource) Metadata(_ context.Context, request datasource.MetadataRequest, response *datasource.MetadataResponse) {
	response.TypeName = request.ProviderTypeName + "_credential"
}

func (d *credentialDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, response *datasource.SchemaResponse) {
	response.Schema = schema.Schema{
		MarkdownDescription: "Finds a credential that exists, such as one that somebody connected in Subimage. Give its `id`, or its `type` with or without its `name`. It's an error if no credential matches, or if several do.\n\nThe API client needs the viewer role.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "ID of the credential.",
			},
			"type": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Type of the credential, such as `github.app`.",
			},
			"name": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Name of the credential, exactly as Subimage shows it.",
			},
			"settings": schema.DynamicAttribute{
				Computed:            true,
				MarkdownDescription: "Every setting of the credential, as an object.",
			},
			"computed": schema.DynamicAttribute{
				Computed:            true,
				MarkdownDescription: "Values that Subimage sets itself, as an object.",
			},
			"secret_ref": schema.SingleNestedAttribute{
				Computed:            true,
				MarkdownDescription: "Where the secret is in AWS Secrets Manager. It's null when Subimage stores the secret, or when the credential has none.",
				Attributes: map[string]schema.Attribute{
					"arn": schema.StringAttribute{
						Computed:            true,
						MarkdownDescription: "ARN of the secret.",
					},
					"via_credential_id": schema.StringAttribute{
						Computed:            true,
						MarkdownDescription: "ID of the credential that reads the secret.",
					},
				},
			},
			"status": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "`active`, `unverified` when Subimage couldn't reach the host, `verifying`, `needs_reinstall` when the provider refused the credential, `suspended`, or `revoked`.",
			},
		},
	}
}

func (d *credentialDataSource) Configure(_ context.Context, request datasource.ConfigureRequest, _ *datasource.ConfigureResponse) {
	d.tenant, _ = request.ProviderData.(*tenant)
}

func (d *credentialDataSource) ValidateConfig(ctx context.Context, request datasource.ValidateConfigRequest, response *datasource.ValidateConfigResponse) {
	var config credentialDataModel
	response.Diagnostics.Append(request.Config.Get(ctx, &config)...)
	if response.Diagnostics.HasError() {
		return
	}
	// An argument that Terraform doesn't know yet can still turn out to be null. Terraform
	// calls this again before the read, when it knows each one.
	switch {
	case credentialGiven(config.ID) && (credentialGiven(config.Type) || credentialGiven(config.Name)):
		response.Diagnostics.AddAttributeError(path.Root("id"), "Too many arguments", "Give either id, or type and name.")
	case config.ID.IsNull() && config.Type.IsNull():
		response.Diagnostics.AddError("Which credential?", "Give either id, or type. Add name if there are several credentials of the type.")
	}
}

func (d *credentialDataSource) Read(ctx context.Context, request datasource.ReadRequest, response *datasource.ReadResponse) {
	var model credentialDataModel
	response.Diagnostics.Append(request.Config.Get(ctx, &model)...)
	response.Diagnostics.Append(d.tenant.checkVersion(ctx, credentialList)...)
	if response.Diagnostics.HasError() {
		return
	}
	credential, diagnostics := d.find(ctx, model)
	response.Diagnostics.Append(diagnostics...)
	if response.Diagnostics.HasError() {
		return
	}
	credentialType, diagnostics := d.tenant.credentialType(ctx, credential.TypeId)
	response.Diagnostics.Append(diagnostics...)
	if response.Diagnostics.HasError() {
		return
	}
	form := newCredentialForm(credentialType)
	model.ID = types.StringValue(credential.CredentialId)
	model.Type = types.StringValue(credential.TypeId)
	model.Name = credentialText(credential.Name)
	model.Settings = form.settings(credential.State)
	model.Computed = form.computed(credential.State)
	model.SecretRef = credentialReferenceOf(credential)
	model.Status = types.StringValue(credentialStatus(credential))
	response.Diagnostics.Append(response.State.Set(ctx, &model)...)
}

func (d *credentialDataSource) find(ctx context.Context, model credentialDataModel) (*api.CredentialResponse, diag.Diagnostics) {
	var diagnostics diag.Diagnostics
	if !model.ID.IsNull() {
		found, err := d.tenant.credential(ctx, model.ID.ValueString())
		switch {
		case client.IsNotFound(err):
			diagnostics.AddAttributeError(path.Root("id"), "Credential not found", fmt.Sprintf("%s has no credential with the ID %s.", d.tenant.Endpoint(), model.ID.ValueString()))
		case err != nil:
			diagnostics.AddError("Can't read the credential", err.Error())
		default:
			return found, diagnostics
		}
		return nil, diagnostics
	}

	// A misspelled type would otherwise look like a credential that doesn't exist.
	typeID := model.Type.ValueString()
	if _, diagnostics := d.tenant.credentialType(ctx, typeID); diagnostics.HasError() {
		return nil, diagnostics
	}
	all, err := d.tenant.findCredentials(ctx, typeID)
	if err != nil {
		diagnostics.AddError("Can't list the credentials", err.Error())
		return nil, diagnostics
	}
	var matches []*api.CredentialResponse
	for i, credential := range all {
		if model.Name.IsNull() || model.Name.Equal(credentialText(credential.Name)) {
			matches = append(matches, &all[i])
		}
	}
	wanted := typeID
	if !model.Name.IsNull() {
		wanted += fmt.Sprintf(" with the name %q", model.Name.ValueString())
	}
	switch len(matches) {
	case 1:
		return matches[0], diagnostics
	case 0:
		diagnostics.AddError("Credential not found", fmt.Sprintf("%s has no credential of the type %s.", d.tenant.Endpoint(), wanted))
	default:
		lines := make([]string, len(matches))
		for i, credential := range matches {
			lines[i] = "- " + credential.CredentialId
			if name := credentialText(credential.Name); !name.IsNull() {
				lines[i] += fmt.Sprintf(" (%s)", name.ValueString())
			}
		}
		diagnostics.AddError("Several credentials match", fmt.Sprintf("%s has %d credentials of the type %s. Give the id of one of them:\n%s", d.tenant.Endpoint(), len(matches), wanted, strings.Join(lines, "\n")))
	}
	return nil, diagnostics
}

func (t *tenant) findCredentials(ctx context.Context, typeID string) ([]api.CredentialResponse, error) {
	var found []api.CredentialResponse
	for credential, err := range client.All(func(limit, offset int) (client.Page[api.CredentialResponse], error) {
		page, err := t.CredentialsListCredentialsWithResponse(ctx, &api.CredentialsListCredentialsParams{Limit: &limit, Offset: &offset, TypeId: &typeID})
		if err != nil {
			return client.Page[api.CredentialResponse]{}, err
		}
		if page.JSON200 == nil {
			return client.Page[api.CredentialResponse]{}, errCredentialAnswer
		}
		return client.Page[api.CredentialResponse]{Items: page.JSON200.Items, Total: page.JSON200.TotalCount}, nil
	}) {
		if err != nil {
			return nil, err
		}
		found = append(found, credential)
	}
	return found, nil
}
