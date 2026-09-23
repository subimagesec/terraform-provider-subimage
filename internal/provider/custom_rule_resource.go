package provider

import (
	"context"
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/subimagesec/terraform-provider-subimage/internal/client"
)

var (
	_ resource.Resource                = (*customRuleResource)(nil)
	_ resource.ResourceWithConfigure   = (*customRuleResource)(nil)
	_ resource.ResourceWithImportState = (*customRuleResource)(nil)
)

type customRuleResource struct{ client *client.Client }

type customRuleModel struct {
	ID                         types.String       `tfsdk:"id"`
	Name                       types.String       `tfsdk:"name"`
	Description                types.String       `tfsdk:"description"`
	Facts                      []factModel        `tfsdk:"facts"`
	OutputFields               []outputFieldModel `tfsdk:"output_fields"`
	Tags                       types.Set          `tfsdk:"tags"`
	References                 []referenceModel   `tfsdk:"references"`
	AllowCommunityContribution types.Bool         `tfsdk:"allow_community_contribution"`
	Version                    types.Int64        `tfsdk:"version"`
	CreatedAt                  types.String       `tfsdk:"created_at"`
	UpdatedAt                  types.String       `tfsdk:"updated_at"`
}

type factModel struct {
	ID                types.String `tfsdk:"id"`
	Name              types.String `tfsdk:"name"`
	Description       types.String `tfsdk:"description"`
	Module            types.String `tfsdk:"module"`
	CypherQuery       types.String `tfsdk:"cypher_query"`
	CypherVisualQuery types.String `tfsdk:"cypher_visual_query"`
	AssetLabel        types.String `tfsdk:"asset_label"`
	AssetIDField      types.String `tfsdk:"asset_id_field"`
}

type outputFieldModel struct {
	Name types.String `tfsdk:"name"`
	Type types.String `tfsdk:"type"`
}

type referenceModel struct {
	Title types.String `tfsdk:"title"`
	URL   types.String `tfsdk:"url"`
}

func NewCustomRuleResource() resource.Resource { return &customRuleResource{} }

func (r *customRuleResource) Metadata(_ context.Context, request resource.MetadataRequest, response *resource.MetadataResponse) {
	response.TypeName = request.ProviderTypeName + "_custom_rule"
}

func requiredString(description string) schema.StringAttribute {
	return schema.StringAttribute{
		Required: true, MarkdownDescription: description,
		Validators: []validator.String{stringvalidator.LengthAtLeast(1)},
	}
}

func (r *customRuleResource) Schema(_ context.Context, _ resource.SchemaRequest, response *resource.SchemaResponse) {
	id := requiredString("Immutable custom-rule identifier. Changing it replaces the rule. Must not contain `/` or equal `.` or `..`. Import uses this ID.")
	id.Validators = append(id.Validators,
		stringvalidator.RegexMatches(regexp.MustCompile(`^[^/]+$`), "must not contain '/'"),
		stringvalidator.RegexMatches(regexp.MustCompile(`\S`), "must not be blank"),
		stringvalidator.NoneOf(".", ".."),
	)
	id.PlanModifiers = []planmodifier.String{stringplanmodifier.RequiresReplace()}
	outputType := requiredString("Output value type: `string`, `number`, or `boolean`.")
	outputType.Validators = append(outputType.Validators, stringvalidator.OneOf("string", "number", "boolean"))
	referenceType := types.ObjectType{AttrTypes: map[string]attr.Type{"title": types.StringType, "url": types.StringType}}
	response.Schema = schema.Schema{
		MarkdownDescription: "Manage a custom security rule definition. Requires an operator or admin M2M application. Findings are evaluated asynchronously; deleting the definition does not wait for graph cleanup, which occurs on the next Findings sync.",
		Attributes: map[string]schema.Attribute{
			"id":          id,
			"name":        requiredString("Human-readable rule name."),
			"description": requiredString("Description of the rule's security purpose."),
			"facts": schema.ListNestedAttribute{
				Required: true, MarkdownDescription: "Ordered fact definitions. The API validates Cypher syntax, explicit RETURN aliases, output-field parity, and the asset anchor.",
				Validators: []validator.List{listvalidator.SizeAtLeast(1)},
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"id":                  requiredString("Fact identifier."),
					"name":                requiredString("Fact name."),
					"description":         requiredString("Fact description."),
					"module":              requiredString("Module name from the public API, such as `AWS`, `GCP`, or `GitHub`. Values are case-sensitive."),
					"cypher_query":        requiredString("Read-only Cypher query with explicit RETURN aliases matching output_fields."),
					"cypher_visual_query": requiredString("Read-only Cypher query returning the graph visualization."),
					"asset_label":         requiredString("Cartography label for the finding's asset anchor."),
					"asset_id_field":      requiredString("Output field containing the anchored asset's ID."),
				}},
			},
			"output_fields": schema.ListNestedAttribute{
				Required: true, MarkdownDescription: "Ordered output-field definitions matching the fact queries' RETURN aliases.",
				Validators: []validator.List{listvalidator.SizeAtLeast(1)},
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"name": requiredString("RETURN alias for this output field."), "type": outputType,
				}},
			},
			"tags": schema.SetAttribute{
				Optional: true, Computed: true, ElementType: types.StringType,
				Default:             setdefault.StaticValue(types.SetValueMust(types.StringType, []attr.Value{})),
				MarkdownDescription: "Unordered rule tags. Defaults to an empty set.",
			},
			"references": schema.ListNestedAttribute{
				Optional: true, Computed: true,
				Default:             listdefault.StaticValue(types.ListValueMust(referenceType, []attr.Value{})),
				MarkdownDescription: "Ordered reference links. Defaults to an empty list.",
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"title": requiredString("Reference title."), "url": requiredString("Reference URL."),
				}},
			},
			"allow_community_contribution": schema.BoolAttribute{
				Optional: true, Computed: true, Default: booldefault.StaticBool(false),
				MarkdownDescription: "Whether to allow community contribution of this rule. Defaults to false.",
			},
			"version":    schema.Int64Attribute{Computed: true, MarkdownDescription: "Server-managed rule version, incremented when fact definitions change."},
			"created_at": schema.StringAttribute{Computed: true, MarkdownDescription: "Creation time in RFC 3339 format.", PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"updated_at": schema.StringAttribute{Computed: true, MarkdownDescription: "Last update time in RFC 3339 format."},
		},
	}
}

func (r *customRuleResource) Configure(_ context.Context, request resource.ConfigureRequest, response *resource.ConfigureResponse) {
	if request.ProviderData == nil {
		return
	}
	api, ok := request.ProviderData.(*client.Client)
	if !ok {
		response.Diagnostics.AddError("Unexpected provider configuration", "Expected the SubImage API client; please report this provider bug.")
		return
	}
	r.client = api
}

func (r *customRuleResource) Create(ctx context.Context, request resource.CreateRequest, response *resource.CreateResponse) {
	var model customRuleModel
	response.Diagnostics.Append(request.Plan.Get(ctx, &model)...)
	if response.Diagnostics.HasError() {
		return
	}
	input, diagnostics := model.input(ctx)
	response.Diagnostics.Append(diagnostics...)
	if response.Diagnostics.HasError() {
		return
	}
	rule, err := r.client.CreateCustomRule(ctx, input)
	if err != nil {
		response.Diagnostics.AddError("Could not create custom rule", err.Error())
		return
	}
	response.Diagnostics.Append(model.refresh(ctx, rule)...)
	response.Diagnostics.Append(response.State.Set(ctx, &model)...)
}

func (r *customRuleResource) Read(ctx context.Context, request resource.ReadRequest, response *resource.ReadResponse) {
	var model customRuleModel
	response.Diagnostics.Append(request.State.Get(ctx, &model)...)
	if response.Diagnostics.HasError() {
		return
	}
	rule, err := r.client.GetCustomRule(ctx, model.ID.ValueString())
	if client.IsNotFound(err) {
		response.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		response.Diagnostics.AddError("Could not read custom rule", err.Error())
		return
	}
	response.Diagnostics.Append(model.refresh(ctx, rule)...)
	response.Diagnostics.Append(response.State.Set(ctx, &model)...)
}

func (r *customRuleResource) Update(ctx context.Context, request resource.UpdateRequest, response *resource.UpdateResponse) {
	var model customRuleModel
	response.Diagnostics.Append(request.Plan.Get(ctx, &model)...)
	if response.Diagnostics.HasError() {
		return
	}
	input, diagnostics := model.input(ctx)
	response.Diagnostics.Append(diagnostics...)
	if response.Diagnostics.HasError() {
		return
	}
	rule, err := r.client.UpdateCustomRule(ctx, input)
	if err != nil {
		response.Diagnostics.AddError("Could not update custom rule", err.Error())
		return
	}
	response.Diagnostics.Append(model.refresh(ctx, rule)...)
	response.Diagnostics.Append(response.State.Set(ctx, &model)...)
}

func (r *customRuleResource) Delete(ctx context.Context, request resource.DeleteRequest, response *resource.DeleteResponse) {
	var model customRuleModel
	response.Diagnostics.Append(request.State.Get(ctx, &model)...)
	if response.Diagnostics.HasError() {
		return
	}
	err := r.client.DeleteCustomRule(ctx, model.ID.ValueString())
	if err != nil && !client.IsNotFound(err) {
		response.Diagnostics.AddError("Could not delete custom rule", err.Error())
	}
}

func (r *customRuleResource) ImportState(ctx context.Context, request resource.ImportStateRequest, response *resource.ImportStateResponse) {
	if err := client.ValidateRuleID(request.ID); err != nil {
		response.Diagnostics.AddError("Invalid custom-rule import ID", err.Error())
		return
	}
	resource.ImportStatePassthroughID(ctx, path.Root("id"), request, response)
}

func (m *customRuleModel) input(ctx context.Context) (client.CustomRuleInput, diag.Diagnostics) {
	input := client.CustomRuleInput{
		ID: m.ID.ValueString(), Name: m.Name.ValueString(), Description: m.Description.ValueString(),
		AllowCommunityContribution: m.AllowCommunityContribution.ValueBool(),
		Facts:                      make([]client.Fact, len(m.Facts)), OutputFields: make([]client.OutputField, len(m.OutputFields)),
		References: make([]client.Reference, len(m.References)), Tags: []string{},
	}
	diagnostics := m.Tags.ElementsAs(ctx, &input.Tags, false)
	for i, fact := range m.Facts {
		input.Facts[i] = client.Fact{
			ID: fact.ID.ValueString(), Name: fact.Name.ValueString(),
			Description: fact.Description.ValueString(), Module: fact.Module.ValueString(),
			CypherQuery: fact.CypherQuery.ValueString(), CypherVisualQuery: fact.CypherVisualQuery.ValueString(),
			AssetLabel: fact.AssetLabel.ValueString(), AssetIDField: fact.AssetIDField.ValueString(),
		}
	}
	for i, field := range m.OutputFields {
		input.OutputFields[i] = client.OutputField{Name: field.Name.ValueString(), Type: field.Type.ValueString()}
	}
	for i, reference := range m.References {
		input.References[i] = client.Reference{Title: reference.Title.ValueString(), URL: reference.URL.ValueString()}
	}
	return input, diagnostics
}

func (m *customRuleModel) refresh(ctx context.Context, rule *client.CustomRule) diag.Diagnostics {
	m.ID, m.Name, m.Description = types.StringValue(rule.ID), types.StringValue(rule.Name), types.StringValue(rule.Description)
	m.AllowCommunityContribution = types.BoolValue(rule.AllowCommunityContribution)
	m.Version = types.Int64Value(rule.Version)
	m.CreatedAt, m.UpdatedAt = types.StringValue(rule.CreatedAt), types.StringValue(rule.UpdatedAt)
	var diagnostics diag.Diagnostics
	m.Tags, diagnostics = types.SetValueFrom(ctx, types.StringType, append([]string{}, rule.Tags...))
	m.Facts = make([]factModel, len(rule.Facts))
	for i, fact := range rule.Facts {
		m.Facts[i] = factModel{
			ID: types.StringValue(fact.ID), Name: types.StringValue(fact.Name),
			Description: types.StringValue(fact.Description), Module: types.StringValue(fact.Module),
			CypherQuery: types.StringValue(fact.CypherQuery), CypherVisualQuery: types.StringValue(fact.CypherVisualQuery),
			AssetLabel: types.StringValue(fact.AssetLabel), AssetIDField: types.StringValue(fact.AssetIDField),
		}
	}
	m.OutputFields = make([]outputFieldModel, len(rule.OutputFields))
	for i, field := range rule.OutputFields {
		m.OutputFields[i] = outputFieldModel{Name: types.StringValue(field.Name), Type: types.StringValue(field.Type)}
	}
	m.References = make([]referenceModel, len(rule.References))
	for i, reference := range rule.References {
		m.References[i] = referenceModel{Title: types.StringValue(reference.Title), URL: types.StringValue(reference.URL)}
	}
	return diagnostics
}
