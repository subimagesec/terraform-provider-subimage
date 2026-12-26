package provider

import (
	"context"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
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
	"github.com/oapi-codegen/nullable"

	"github.com/subimagesec/terraform-provider-subimage/internal/client"
	"github.com/subimagesec/terraform-provider-subimage/internal/client/api"
)

const customRulesPath = "/api/findings/custom-rules"

// The API puts the ID in a path, where a slash, or an ID made of dots, would lead
// to another address.
var customRuleID = regexp.MustCompile(`^[^/]*[^/.][^/]*$`)

var (
	_ resource.ResourceWithConfigure   = (*customRuleResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*customRuleResource)(nil)
	_ resource.ResourceWithImportState = (*customRuleResource)(nil)
)

type customRuleResource struct{ tenant *tenant }

type customRuleModel struct {
	ID                         types.String          `tfsdk:"id"`
	Name                       types.String          `tfsdk:"name"`
	Description                types.String          `tfsdk:"description"`
	Facts                      []customRuleFact      `tfsdk:"facts"`
	References                 []customRuleReference `tfsdk:"references"`
	Tags                       []string              `tfsdk:"tags"`
	AllowCommunityContribution types.Bool            `tfsdk:"allow_community_contribution"`
	Tenant                     types.String          `tfsdk:"tenant"`
}

type customRuleFact struct {
	ID                types.String `tfsdk:"id"`
	Name              types.String `tfsdk:"name"`
	Description       types.String `tfsdk:"description"`
	CypherQuery       types.String `tfsdk:"cypher_query"`
	CypherVisualQuery types.String `tfsdk:"cypher_visual_query"`
	AssetLabel        types.String `tfsdk:"asset_label"`
	AssetIDField      types.String `tfsdk:"asset_id_field"`
	IdentityFields    []string     `tfsdk:"identity_fields"`
	DisplayField      types.String `tfsdk:"display_field"`
}

type customRuleReference struct {
	Title types.String `tfsdk:"title"`
	URL   types.String `tfsdk:"url"`
}

// uniqueFactIDs refuses two facts with the same ID. The API would accept them, and
// use the settings of only one.
type uniqueFactIDs struct{}

func (uniqueFactIDs) Description(context.Context) string {
	return "each fact must have an ID of its own"
}

func (v uniqueFactIDs) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (uniqueFactIDs) ValidateList(_ context.Context, request validator.ListRequest, response *validator.ListResponse) {
	first := map[string]int{}
	for i, element := range request.ConfigValue.Elements() {
		fact, _ := element.(types.Object)
		id, ok := fact.Attributes()["id"].(types.String)
		if !ok || id.IsNull() || id.IsUnknown() {
			continue
		}
		if earlier, taken := first[id.ValueString()]; taken {
			response.Diagnostics.AddAttributeError(request.Path.AtListIndex(i).AtName("id"), "Two facts have the same ID",
				fmt.Sprintf("facts[%d] and facts[%d] both have the ID %q. Give each fact of the rule an ID of its own.", earlier, i, id.ValueString()))
			continue
		}
		first[id.ValueString()] = i
	}
}

func newCustomRuleResource() resource.Resource { return &customRuleResource{} }

func (r *customRuleResource) Metadata(_ context.Context, request resource.MetadataRequest, response *resource.MetadataResponse) {
	response.TypeName = request.ProviderTypeName + "_custom_rule"
}

func (r *customRuleResource) Schema(_ context.Context, _ resource.SchemaRequest, response *resource.SchemaResponse) {
	required := func(description string, more ...validator.String) schema.StringAttribute {
		return schema.StringAttribute{
			Required:            true,
			MarkdownDescription: description,
			Validators:          append([]validator.String{stringvalidator.LengthAtLeast(1)}, more...),
		}
	}
	id := required("ID of the rule, such as `public-s3-buckets`. It can't match the ID of a built-in rule or of another custom rule, and it can't contain a slash. Changing it deletes the rule and its findings, and then creates a new rule. If Subimage could refuse the new rule, set `create_before_destroy = true` in the resource's `lifecycle` block, so that the old rule stays until the new one exists.",
		stringvalidator.RegexMatches(customRuleID, "can't contain a slash, or consist only of dots"))
	id.PlanModifiers = []planmodifier.String{stringplanmodifier.RequiresReplace()}

	response.Schema = schema.Schema{
		MarkdownDescription: "A custom rule: a detection that you write in [Cypher](https://neo4j.com/docs/cypher-manual/current/introduction/). It runs after every sync, next to the built-in rules, and each row that it returns becomes a finding.\n\n" +
			"Subimage runs the queries against your data before it saves the rule, and refuses a rule that would fail.\n\n" +
			"The API client needs the operator role.\n\n" +
			"If somebody changes or deletes the rule in Subimage, the next plan shows it, and the next apply restores your version. If Subimage already has a rule with the same ID, the apply stops and leaves that rule as it is. Import it to manage it with Terraform.\n\n" +
			"~> Destroying this resource deletes the rule and all of its findings, including the accepted ones.",
		Attributes: map[string]schema.Attribute{
			"id":          id,
			"name":        required("Title of the rule."),
			"description": required("What the rule detects."),
			"facts": schema.ListNestedAttribute{
				Required:            true,
				MarkdownDescription: "Queries of the rule. Each one is a detection of its own, and all their findings belong to the rule.",
				Validators:          []validator.List{listvalidator.SizeAtLeast(1), uniqueFactIDs{}},
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"id":                  required("ID of the fact, unique in the rule. Changing it closes the fact's findings and opens new ones."),
					"name":                required("Name of the fact."),
					"description":         required("What the query looks for."),
					"cypher_query":        required("Query that returns one row for each finding. It must be read-only, have a `LIMIT`, and name every returned column with `AS`. Rows past the `LIMIT` don't become findings, so set it higher than the number of rows that you expect."),
					"cypher_visual_query": required("Query that draws a finding in the graph view. Use the same `MATCH`, and return whole nodes. It must have a `LIMIT` too."),
					"asset_label": required("Label of the node that a finding is about, such as `AWSS3Bucket`. The query must match it.",
						stringvalidator.RegexMatches(regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*$`), "must start with a letter, and contain only letters, digits, and underscores")),
					"asset_id_field": required("Returned column that holds the `id` of that node, such as `id` for `b.id AS id`."),
					"identity_fields": schema.SetAttribute{
						Optional:            true,
						ElementType:         types.StringType,
						MarkdownDescription: "Returned columns that identify a finding from one sync to the next. While they stay the same, a change in another column updates the finding. Defaults to every returned column. Changing them closes the fact's findings and opens new ones.",
						Validators:          []validator.Set{setvalidator.SizeAtLeast(1), setvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1))},
					},
					"display_field": schema.StringAttribute{
						Optional:            true,
						MarkdownDescription: "Returned column to show as the name of a finding. Defaults to the ID of the asset.",
						Validators:          []validator.String{stringvalidator.LengthAtLeast(1)},
					},
				}},
			},
			"references": schema.ListNestedAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Links to show on the rule, such as a guide that says how to fix a finding.",
				Default: listdefault.StaticValue(types.ListValueMust(
					types.ObjectType{AttrTypes: map[string]attr.Type{"title": types.StringType, "url": types.StringType}}, []attr.Value{})),
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"title": required("Text of the link."),
					"url":   required("Address of the page."),
				}},
			},
			"tags": schema.SetAttribute{
				Optional:            true,
				Computed:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "Tags to filter rules by. Subimage marks every custom rule itself, so `custom` isn't allowed here.",
				Default:             setdefault.StaticValue(types.SetValueMust(types.StringType, []attr.Value{})),
				// The API drops or trims these without an error, and every plan would then
				// show a change.
				Validators: []validator.Set{setvalidator.ValueStringsAre(
					stringvalidator.RegexMatches(regexp.MustCompile(`^\S(.*\S)?$`), "can't be empty, or start or end with a space"),
					stringvalidator.NoneOfCaseInsensitive("custom"),
				)},
			},
			"allow_community_contribution": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Whether Subimage can propose the rule to the open source [Cartography](https://github.com/cartography-cncf/cartography) project. A proposal holds the queries and their settings, and no findings. Defaults to `false`.",
				Default:             booldefault.StaticBool(false),
			},
			"tenant": tenantAttribute(),
		},
	}
}

func (r *customRuleResource) Configure(_ context.Context, request resource.ConfigureRequest, _ *resource.ConfigureResponse) {
	// Terraform also validates resources before it configures the provider.
	r.tenant, _ = request.ProviderData.(*tenant)
}

func (r *customRuleResource) ModifyPlan(ctx context.Context, request resource.ModifyPlanRequest, response *resource.ModifyPlanResponse) {
	response.Diagnostics.Append(r.tenant.checkPath(ctx, customRulesPath, r.tenant.HasItems)...)
	if response.Diagnostics.HasError() || request.State.Raw.IsNull() || request.Plan.Raw.IsNull() {
		return
	}

	// A new ID replaces the rule, and Terraform deletes the old one first. If the
	// create then failed, the rule and its findings would be gone.
	var before, after types.String
	response.Diagnostics.Append(request.State.GetAttribute(ctx, path.Root("id"), &before)...)
	response.Diagnostics.Append(request.Plan.GetAttribute(ctx, path.Root("id"), &after)...)
	if response.Diagnostics.HasError() || after.IsUnknown() || after.Equal(before) {
		return
	}
	response.Diagnostics.Append(r.checkFree(ctx, after.ValueString())...)
	if response.Diagnostics.HasError() {
		return
	}
	// This finds only the built-in rules that are on in this tenant. The API has no
	// call that finds the others before the create.
	_, err := r.tenant.FindingsGetRuleDetailsWithResponse(ctx, after.ValueString(), nil)
	switch {
	case err == nil:
		response.Diagnostics.AddAttributeError(path.Root("id"), customRuleTaken,
			fmt.Sprintf("Subimage has a built-in rule with the ID %q. Nothing was changed. Choose another ID.", after.ValueString()))
	case !client.IsNotFound(err):
		response.Diagnostics.AddError("Can't check whether a built-in rule has the ID", err.Error())
	}
}

// checkFree stops when a custom rule already has this ID.
func (r *customRuleResource) checkFree(ctx context.Context, id string) diag.Diagnostics {
	var diagnostics diag.Diagnostics
	_, err := r.get(ctx, id)
	switch {
	case err == nil:
		diagnostics.AddAttributeError(path.Root("id"), customRuleTaken, customRuleTakenHelp(id))
	case !client.IsNotFound(err):
		diagnostics.AddError("Can't check whether the custom rule exists", err.Error())
	}
	return diagnostics
}

func (r *customRuleResource) Create(ctx context.Context, request resource.CreateRequest, response *resource.CreateResponse) {
	var plan customRuleModel
	response.Diagnostics.Append(request.Plan.Get(ctx, &plan)...)
	if response.Diagnostics.HasError() {
		return
	}
	id := plan.ID.ValueString()

	// A rule that isn't there now, and is there after a create whose answer was lost,
	// comes from that create.
	response.Diagnostics.Append(r.checkFree(ctx, id)...)
	if response.Diagnostics.HasError() {
		return
	}

	var rule *api.CustomRuleResponse
	created, err := r.tenant.FindingsCreateCustomRuleWithResponse(ctx, plan.request())
	if err == nil {
		rule = created.JSON201
	} else {
		conflict := client.HasCode(err, "custom_rule_conflict")
		if !conflict && !client.MayHaveApplied(err) {
			response.Diagnostics.AddError("Can't create the custom rule", err.Error())
			return
		}
		found, readErr := r.get(ctx, id)
		switch {
		// The API also answers 409 for the ID of a built-in rule, and says so.
		case readErr != nil && conflict:
			response.Diagnostics.AddAttributeError(path.Root("id"), "Can't create the custom rule", err.Error())
			return
		case readErr != nil:
			response.Diagnostics.AddError("Can't tell whether the custom rule was created",
				fmt.Sprintf("%s\n\nRun terraform apply again. If it then says that the ID is taken, this create did work: import the rule with the ID %q.", err, id))
			return
		case conflict || !reflect.DeepEqual(plan.request(), r.model(found).request()):
			response.Diagnostics.AddAttributeError(path.Root("id"), customRuleTaken, customRuleTakenHelp(id))
			return
		}
		rule = found
	}
	response.Diagnostics.Append(response.State.Set(ctx, r.model(rule))...)
}

func (r *customRuleResource) Read(ctx context.Context, request resource.ReadRequest, response *resource.ReadResponse) {
	var state customRuleModel
	response.Diagnostics.Append(request.State.Get(ctx, &state)...)
	response.Diagnostics.Append(r.tenant.checkState(state.Tenant)...)
	if response.Diagnostics.HasError() {
		return
	}
	response.Diagnostics.Append(r.tenant.checkPath(ctx, customRulesPath, r.tenant.HasItems)...)
	if response.Diagnostics.HasError() {
		return
	}
	rule, err := r.get(ctx, state.ID.ValueString())
	if client.IsNotFound(err) {
		response.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		response.Diagnostics.AddError("Can't read the custom rule", err.Error())
		return
	}
	response.Diagnostics.Append(response.State.Set(ctx, r.model(rule))...)
}

func (r *customRuleResource) Update(ctx context.Context, request resource.UpdateRequest, response *resource.UpdateResponse) {
	var plan, state customRuleModel
	response.Diagnostics.Append(request.Plan.Get(ctx, &plan)...)
	response.Diagnostics.Append(request.State.Get(ctx, &state)...)
	response.Diagnostics.Append(r.tenant.checkState(state.Tenant)...)
	if response.Diagnostics.HasError() {
		return
	}
	id := plan.ID.ValueString()

	// The API has no revision to send for a rule, so this read is what protects a
	// change that somebody made after the plan.
	current, err := r.get(ctx, id)
	if err != nil && !client.IsNotFound(err) {
		response.Diagnostics.AddError("Can't read the custom rule before the update", err.Error())
		return
	}
	if err == nil && !reflect.DeepEqual(state.request(), r.model(current).request()) {
		response.Diagnostics.AddError("The custom rule changed after the plan",
			fmt.Sprintf("Somebody changed the rule %q outside this run, and nothing was overwritten. Run terraform plan again to see the difference.", id))
		return
	}
	var updated *api.FindingsUpdateCustomRuleResponse
	if err == nil {
		updated, err = r.tenant.FindingsUpdateCustomRuleWithResponse(ctx, id, plan.request())
	}
	if client.IsNotFound(err) {
		response.Diagnostics.AddError("The custom rule was deleted after the plan",
			fmt.Sprintf("Somebody deleted the rule %q outside this run. Run terraform plan again to create it.", id))
		return
	}
	if err != nil {
		detail := err.Error()
		if client.MayHaveApplied(err) {
			detail += "\n\nSubimage may have saved the change anyway. Run terraform plan again to see what is left to change."
		}
		response.Diagnostics.AddError("Can't update the custom rule", detail)
		return
	}
	response.Diagnostics.Append(response.State.Set(ctx, r.model(updated.JSON200))...)
}

func (r *customRuleResource) Delete(ctx context.Context, request resource.DeleteRequest, response *resource.DeleteResponse) {
	var state customRuleModel
	response.Diagnostics.Append(request.State.Get(ctx, &state)...)
	response.Diagnostics.Append(r.tenant.checkState(state.Tenant)...)
	if response.Diagnostics.HasError() {
		return
	}
	_, err := r.tenant.FindingsDeleteCustomRuleWithResponse(ctx, state.ID.ValueString())
	if err != nil && !client.IsNotFound(err) {
		response.Diagnostics.AddError("Can't delete the custom rule", err.Error())
	}
}

func (r *customRuleResource) ImportState(ctx context.Context, request resource.ImportStateRequest, response *resource.ImportStateResponse) {
	if !customRuleID.MatchString(request.ID) {
		response.Diagnostics.AddError("Not the ID of a custom rule", "The ID can't contain a slash, or consist only of dots. Use the ID that the rule has in Subimage, such as public-s3-buckets.")
		return
	}
	resource.ImportStatePassthroughID(ctx, path.Root("id"), request, response)
}

const customRuleTaken = "The ID of the custom rule is taken"

func customRuleTakenHelp(id string) string {
	return fmt.Sprintf("Subimage already has a custom rule with the ID %q, and it wasn't changed. To manage that rule with Terraform, import it with this ID. To keep both, choose another ID.", id)
}

func (r *customRuleResource) get(ctx context.Context, id string) (*api.CustomRuleResponse, error) {
	response, err := r.tenant.FindingsGetCustomRuleWithResponse(ctx, id)
	if err != nil {
		return nil, err
	}
	return response.JSON200, nil
}

// request returns the model as the API takes it. Sets are sorted, so that two
// requests for the same rule are equal.
func (m *customRuleModel) request() api.CustomRuleRequest {
	// Never nil: the API refuses null for a list.
	tags, references := append([]string{}, m.Tags...), make([]api.CustomReferenceRequest, len(m.References))
	slices.Sort(tags)
	for i, reference := range m.References {
		references[i] = api.CustomReferenceRequest{Title: reference.Title.ValueString(), Url: reference.URL.ValueString()}
	}
	facts := make([]api.CustomFactRequest, len(m.Facts))
	for i, fact := range m.Facts {
		facts[i] = api.CustomFactRequest{
			Id:                fact.ID.ValueString(),
			Name:              fact.Name.ValueString(),
			Description:       fact.Description.ValueString(),
			CypherQuery:       fact.CypherQuery.ValueString(),
			CypherVisualQuery: fact.CypherVisualQuery.ValueString(),
			AssetLabel:        fact.AssetLabel.ValueString(),
			AssetIdField:      fact.AssetIDField.ValueString(),
		}
		if len(fact.IdentityFields) > 0 {
			facts[i].IdentityFields = nullable.NewNullableWithValue(slices.Sorted(slices.Values(fact.IdentityFields)))
		}
		if !fact.DisplayField.IsNull() {
			facts[i].DisplayField = nullable.NewNullableWithValue(fact.DisplayField.ValueString())
		}
	}
	return api.CustomRuleRequest{
		Id:                         m.ID.ValueString(),
		Name:                       m.Name.ValueString(),
		Description:                m.Description.ValueString(),
		Facts:                      facts,
		References:                 &references,
		Tags:                       &tags,
		AllowCommunityContribution: m.AllowCommunityContribution.ValueBoolPointer(),
	}
}

// model leaves out what only the server knows, such as a fact's module. Each of
// those would show up as unknown in every plan that changes the rule.
func (r *customRuleResource) model(rule *api.CustomRuleResponse) *customRuleModel {
	model := &customRuleModel{
		ID:                         types.StringValue(rule.Id),
		Name:                       types.StringValue(rule.Name),
		Description:                types.StringValue(rule.Description),
		Facts:                      make([]customRuleFact, len(rule.Facts)),
		References:                 make([]customRuleReference, len(rule.References)),
		Tags:                       []string{},
		AllowCommunityContribution: types.BoolValue(rule.AllowCommunityContribution),
		Tenant:                     types.StringValue(r.tenant.Endpoint()),
	}
	for i, fact := range rule.Facts {
		model.Facts[i] = customRuleFact{
			ID:                types.StringValue(fact.Id),
			Name:              types.StringValue(fact.Name),
			Description:       types.StringValue(fact.Description),
			CypherQuery:       types.StringValue(fact.CypherQuery),
			CypherVisualQuery: types.StringValue(fact.CypherVisualQuery),
			AssetLabel:        types.StringValue(fact.AssetLabel),
			AssetIDField:      types.StringValue(fact.AssetIdField),
		}
		if fields, err := fact.IdentityFields.Get(); err == nil {
			model.Facts[i].IdentityFields = fields
		}
		if field, err := fact.DisplayField.Get(); err == nil {
			model.Facts[i].DisplayField = types.StringValue(field)
		}
	}
	for i, reference := range rule.References {
		model.References[i] = customRuleReference{Title: types.StringValue(reference.Title), URL: types.StringValue(reference.Url)}
	}
	for _, tag := range rule.Tags {
		// Subimage marks custom rules with this tag, and refuses to store it.
		if !strings.EqualFold(tag, "custom") {
			model.Tags = append(model.Tags, tag)
		}
	}
	return model
}
