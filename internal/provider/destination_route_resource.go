package provider

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/resourcevalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/oapi-codegen/nullable"

	"github.com/subimagesec/terraform-provider-subimage/internal/client"
	"github.com/subimagesec/terraform-provider-subimage/internal/client/api"
)

const destinationRouteList = "/api/destinations/routes"

var errDestinationRouteAnswer = errors.New("the API answered without a route")

var (
	_ resource.ResourceWithConfigure        = (*destinationRouteResource)(nil)
	_ resource.ResourceWithConfigValidators = (*destinationRouteResource)(nil)
	_ resource.ResourceWithModifyPlan       = (*destinationRouteResource)(nil)
	_ resource.ResourceWithImportState      = (*destinationRouteResource)(nil)
)

type destinationRouteResource struct{ tenant *tenant }

type destinationRouteModel struct {
	ID      types.String             `tfsdk:"id"`
	Name    types.String             `tfsdk:"name"`
	Enabled types.Bool               `tfsdk:"enabled"`
	Slack   *destinationRouteSlack   `tfsdk:"slack"`
	Email   *destinationRouteEmail   `tfsdk:"email"`
	Webhook *destinationRouteWebhook `tfsdk:"webhook"`
	Linear  *destinationRouteLinear  `tfsdk:"linear"`
	Jira    *destinationRouteJira    `tfsdk:"jira"`
	Filter  *destinationRouteFilter  `tfsdk:"filter"`
	Tenant  types.String             `tfsdk:"tenant"`
}

type destinationRouteSlack struct {
	Channel     types.String `tfsdk:"channel"`
	ChannelName types.String `tfsdk:"channel_name"`
}

type destinationRouteEmail struct {
	Recipients []string `tfsdk:"recipients"`
}

type destinationRouteWebhook struct {
	URL types.String `tfsdk:"url"`
}

type destinationRouteLinear struct {
	TeamID      types.String `tfsdk:"team_id"`
	TeamName    types.String `tfsdk:"team_name"`
	ProjectID   types.String `tfsdk:"project_id"`
	ProjectName types.String `tfsdk:"project_name"`
}

type destinationRouteJira struct {
	ProjectKey         types.String `tfsdk:"project_key"`
	IssueType          types.String `tfsdk:"issue_type"`
	CloudID            types.String `tfsdk:"cloud_id"`
	PriorityID         types.String `tfsdk:"priority_id"`
	PriorityName       types.String `tfsdk:"priority_name"`
	DoneTransitionName types.String `tfsdk:"done_transition_name"`
}

type destinationRouteFilter struct {
	Mode       types.String                `tfsdk:"mode"`
	Conditions []destinationRouteCondition `tfsdk:"conditions"`
}

type destinationRouteCondition struct {
	Field    types.String `tfsdk:"field"`
	Operator types.String `tfsdk:"operator"`
	Value    types.Int64  `tfsdk:"value"`
	Values   []string     `tfsdk:"values"`
}

func newDestinationRouteResource() resource.Resource { return &destinationRouteResource{} }

func (r *destinationRouteResource) Metadata(_ context.Context, request resource.MetadataRequest, response *resource.MetadataResponse) {
	response.TypeName = request.ProviderTypeName + "_destination_route"
}

func (r *destinationRouteResource) Schema(_ context.Context, _ resource.SchemaRequest, response *resource.SchemaResponse) {
	notEmpty := []validator.String{stringvalidator.LengthAtLeast(1)}
	required := func(description string) schema.StringAttribute {
		return schema.StringAttribute{Required: true, MarkdownDescription: description, Validators: notEmpty}
	}
	optional := func(description string) schema.StringAttribute {
		return schema.StringAttribute{Optional: true, MarkdownDescription: description, Validators: notEmpty}
	}
	withDefault := func(value, description string) schema.StringAttribute {
		return schema.StringAttribute{
			Optional: true, Computed: true, Default: stringdefault.StaticString(value),
			MarkdownDescription: description + " Defaults to `" + value + "`.", Validators: notEmpty,
		}
	}
	destination := func(description string, attributes map[string]schema.Attribute) schema.SingleNestedAttribute {
		return schema.SingleNestedAttribute{Optional: true, MarkdownDescription: description, Attributes: attributes}
	}

	response.Schema = schema.Schema{
		MarkdownDescription: "A route that sends issues to Slack, email, a webhook, Linear, or Jira. Set exactly one of `slack`, `email`, `webhook`, `linear`, and `jira`.\n\n" +
			"Connect Slack, Linear, or Jira to Subimage before you use it here.\n\n" +
			"This resource doesn't manage the routes that export the audit trail to Datadog or S3, and can't import them.\n\n" +
			"The API client needs the operator role, both to plan and to apply.\n\n" +
			"If somebody changes or deletes the route in Subimage, the next plan shows it, and the next apply restores your version.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "ID of the route.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Name of the route. An issue's history shows it. It can have up to 256 characters.",
				Validators:          []validator.String{stringvalidator.UTF8LengthBetween(1, 256)},
			},
			"enabled": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
				MarkdownDescription: "Whether Subimage sends issues to the route. Defaults to `true`.",
			},
			"slack": destination("Posts a message to a Slack channel.", map[string]schema.Attribute{
				"channel":      required("ID of the channel, such as `C0123456789`."),
				"channel_name": optional("Name of the channel, to show in Subimage."),
			}),
			"email": destination("Sends an email.", map[string]schema.Attribute{
				"recipients": schema.SetAttribute{
					Required:            true,
					ElementType:         types.StringType,
					MarkdownDescription: "Email addresses to send to.",
					Validators:          []validator.Set{setvalidator.SizeAtLeast(1), setvalidator.ValueStringsAre(notEmpty...)},
				},
			}),
			"webhook": destination("Sends the issue to an address of yours, in a `POST` request.", map[string]schema.Attribute{
				"url": schema.StringAttribute{
					Required:            true,
					Sensitive:           true,
					MarkdownDescription: "Public `https://` address to send to. Terraform hides it in its output, because it can hold a token, and keeps it in the state.",
					Validators:          []validator.String{stringvalidator.RegexMatches(regexp.MustCompile(`^https://`), "must start with https://")},
				},
			}),
			"linear": destination("Creates a ticket in Linear, and keeps it up to date.", map[string]schema.Attribute{
				"team_id":      required("ID of the team that gets the tickets."),
				"team_name":    optional("Name of the team, to show in Subimage."),
				"project_id":   optional("ID of the project to add the tickets to."),
				"project_name": optional("Name of the project, to show in Subimage."),
			}),
			"jira": destination("Creates a ticket in Jira, and keeps it up to date.", map[string]schema.Attribute{
				"project_key":          required("Key of the project that gets the tickets, such as `SEC`."),
				"issue_type":           withDefault("Task", "Type of the tickets."),
				"cloud_id":             optional("ID of the Atlassian site. By default, Subimage uses the first site that you connected."),
				"priority_id":          optional("ID of the priority to give to the tickets."),
				"priority_name":        optional("Name of that priority, to show in Subimage."),
				"done_transition_name": withDefault("Done", "Transition or status that closes a ticket when Subimage closes the issue."),
			}),
			"filter": schema.SingleNestedAttribute{
				Optional:            true,
				MarkdownDescription: "Which issues the route sends. By default, it sends all of them.",
				Attributes: map[string]schema.Attribute{
					"mode": schema.StringAttribute{
						Optional: true, Computed: true, Default: stringdefault.StaticString("match_all"),
						MarkdownDescription: "`match_all` sends an issue that meets every condition, and `match_any` sends an issue that meets at least one. Defaults to `match_all`.",
						Validators:          []validator.String{stringvalidator.OneOf("match_all", "match_any")},
					},
					"conditions": schema.ListNestedAttribute{
						Required:            true,
						MarkdownDescription: "Conditions, up to 50. Set exactly one of `value` and `values` in each.",
						Validators:          []validator.List{listvalidator.SizeBetween(1, 50)},
						NestedObject: schema.NestedAttributeObject{
							Attributes: map[string]schema.Attribute{
								"field": required("What to compare: `priority_score`, `primary_issue_type`, `exploitability`, `exposure`, `blast_radius`, `business_criticality`, `fixability`, `evidence_strength`, `environment`, or `applicability`."),
								"operator": schema.StringAttribute{
									Required:            true,
									MarkdownDescription: "`eq`, `gte`, or `lte` for `priority_score`, and `in` for every other field.",
									Validators:          []validator.String{stringvalidator.OneOf("eq", "gte", "lte", "in")},
								},
								"value": schema.Int64Attribute{
									Optional:            true,
									MarkdownDescription: "Score to compare `priority_score` with, from 0 to 100.",
									Validators: []validator.Int64{
										int64validator.Between(0, 100),
										int64validator.ExactlyOneOf(path.MatchRelative().AtParent().AtName("values")),
									},
								},
								"values": schema.SetAttribute{
									Optional:            true,
									ElementType:         types.StringType,
									MarkdownDescription: "Values that the field can have, such as `internet_exposed` for `exposure`. If Subimage refuses a value, the error lists the ones that it takes.",
									Validators:          []validator.Set{setvalidator.SizeAtLeast(1), setvalidator.ValueStringsAre(notEmpty...)},
								},
							},
						},
					},
				},
			},
			"tenant": tenantAttribute(),
		},
	}
}

func (r *destinationRouteResource) ConfigValidators(context.Context) []resource.ConfigValidator {
	return []resource.ConfigValidator{resourcevalidator.ExactlyOneOf(
		path.MatchRoot("slack"), path.MatchRoot("email"), path.MatchRoot("webhook"), path.MatchRoot("linear"), path.MatchRoot("jira"),
	)}
}

func (r *destinationRouteResource) Configure(_ context.Context, request resource.ConfigureRequest, _ *resource.ConfigureResponse) {
	// Terraform also validates resources before it configures the provider.
	r.tenant, _ = request.ProviderData.(*tenant)
}

func (r *destinationRouteResource) ModifyPlan(ctx context.Context, _ resource.ModifyPlanRequest, response *resource.ModifyPlanResponse) {
	response.Diagnostics.Append(r.tenant.checkVersion(ctx, destinationRouteList)...)
}

func (r *destinationRouteResource) Create(ctx context.Context, request resource.CreateRequest, response *resource.CreateResponse) {
	var plan destinationRouteModel
	response.Diagnostics.Append(request.Plan.Get(ctx, &plan)...)
	if response.Diagnostics.HasError() {
		return
	}
	body := plan.request()
	created, err := r.tenant.DestinationsCreateDestinationRouteWithResponse(ctx,
		&api.DestinationsCreateDestinationRouteParams{IdempotencyKey: client.NewIdempotencyKey()}, body)
	if err == nil && created.JSON201 == nil {
		err = errDestinationRouteAnswer
	}
	if err != nil {
		detail := err.Error()
		if client.MayHaveApplied(err) {
			detail += fmt.Sprintf("\n\nSubimage may have created the route anyway. Before you apply again, look for a route with the name %q in Subimage. If it's there, import it or delete it.", body.Name)
		}
		response.Diagnostics.AddError("Can't create the route", detail)
		return
	}
	r.save(ctx, *created.JSON201, response.State.Set, &response.Diagnostics)
}

func (r *destinationRouteResource) Read(ctx context.Context, request resource.ReadRequest, response *resource.ReadResponse) {
	var id, address types.String
	response.Diagnostics.Append(request.State.GetAttribute(ctx, path.Root("id"), &id)...)
	response.Diagnostics.Append(request.State.GetAttribute(ctx, path.Root("tenant"), &address)...)
	response.Diagnostics.Append(r.tenant.checkState(address)...)
	if response.Diagnostics.HasError() {
		return
	}
	response.Diagnostics.Append(r.tenant.checkVersion(ctx, destinationRouteList)...)
	if response.Diagnostics.HasError() {
		return
	}
	route, err := r.get(ctx, id.ValueString())
	if client.IsNotFound(err) {
		response.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		response.Diagnostics.AddError("Can't read the route", err.Error())
		return
	}
	r.save(ctx, *route, response.State.Set, &response.Diagnostics)
}

func (r *destinationRouteResource) Update(ctx context.Context, request resource.UpdateRequest, response *resource.UpdateResponse) {
	var plan, state destinationRouteModel
	response.Diagnostics.Append(request.Plan.Get(ctx, &plan)...)
	response.Diagnostics.Append(request.State.Get(ctx, &state)...)
	response.Diagnostics.Append(r.tenant.checkState(state.Tenant)...)
	if response.Diagnostics.HasError() {
		return
	}
	id := state.ID.ValueString()

	// The API has no revision to send for a route, so this read is what protects a
	// change that somebody made after the plan.
	route, err := r.get(ctx, id)
	if err == nil {
		current, supported := r.model(*route)
		if !supported || !reflect.DeepEqual(state.request(), current.request()) {
			response.Diagnostics.AddError("The route changed after the plan",
				fmt.Sprintf("Somebody changed the route %q outside this run, and nothing was overwritten. Run terraform plan again to see the difference.", state.Name.ValueString()))
			return
		}
		var updated *api.DestinationsUpdateDestinationRouteResponse
		updated, err = r.tenant.DestinationsUpdateDestinationRouteWithResponse(ctx, id, plan.update())
		if err == nil {
			route = updated.JSON200
			if route == nil {
				err = errDestinationRouteAnswer
			}
		}
	}
	if client.IsNotFound(err) {
		response.Diagnostics.AddError("The route was deleted after the plan",
			fmt.Sprintf("Somebody deleted the route %q outside this run. Run terraform plan again to create it.", state.Name.ValueString()))
		return
	}
	if err != nil {
		detail := err.Error()
		if client.MayHaveApplied(err) {
			detail += "\n\nSubimage may have saved the change anyway. Run terraform plan again to see what is left to change."
		}
		response.Diagnostics.AddError("Can't update the route", detail)
		return
	}
	r.save(ctx, *route, response.State.Set, &response.Diagnostics)
}

func (r *destinationRouteResource) Delete(ctx context.Context, request resource.DeleteRequest, response *resource.DeleteResponse) {
	var state destinationRouteModel
	response.Diagnostics.Append(request.State.Get(ctx, &state)...)
	response.Diagnostics.Append(r.tenant.checkState(state.Tenant)...)
	if response.Diagnostics.HasError() {
		return
	}
	// The API also succeeds for a route that is already gone.
	_, err := r.tenant.DestinationsDeleteDestinationRouteWithResponse(ctx, state.ID.ValueString())
	if err != nil {
		response.Diagnostics.AddError("Can't delete the route", err.Error())
	}
}

func (r *destinationRouteResource) ImportState(ctx context.Context, request resource.ImportStateRequest, response *resource.ImportStateResponse) {
	// The API puts the ID in a path, where a slash, or an ID made of dots, would lead
	// to another address.
	if !customRuleID.MatchString(request.ID) {
		response.Diagnostics.AddError("Not the ID of a route", "The ID can't contain a slash, or consist only of dots.")
		return
	}
	resource.ImportStatePassthroughID(ctx, path.Root("id"), request, response)
}

func (r *destinationRouteResource) get(ctx context.Context, id string) (*api.RouteResponse, error) {
	found, err := r.tenant.DestinationsGetDestinationRouteWithResponse(ctx, id)
	if err != nil {
		return nil, err
	}
	if found.JSON200 == nil {
		return nil, errDestinationRouteAnswer
	}
	return found.JSON200, nil
}

func (r *destinationRouteResource) save(ctx context.Context, route api.RouteResponse, set func(context.Context, any) diag.Diagnostics, diagnostics *diag.Diagnostics) {
	model, supported := r.model(route)
	if !supported {
		diagnostics.AddError("The provider can't manage this route",
			fmt.Sprintf("The route %q sends to %s. This resource manages routes to Slack, email, a webhook, Linear, and Jira.", route.Name, route.Destination))
		return
	}
	diagnostics.Append(set(ctx, model)...)
}

// request returns the model as the API takes it. Sets are sorted, so that two
// requests for the same route are equal.
func (m *destinationRouteModel) request() api.RouteCreate {
	destination, settings := m.destination()
	body := api.RouteCreate{
		Name: m.Name.ValueString(), Enabled: m.Enabled.ValueBoolPointer(),
		Destination: api.RouteCreateDestination(destination), Settings: &settings,
	}
	if m.Filter != nil {
		body.Filter = nullable.NewNullableWithValue(m.Filter.request())
	}
	return body
}

// update sends every setting, and null to remove the filter. The API keeps what a
// request leaves out.
func (m *destinationRouteModel) update() api.RouteUpdate {
	destination, settings := m.destination()
	body := api.RouteUpdate{
		Name:        nullable.NewNullableWithValue(m.Name.ValueString()),
		Enabled:     nullable.NewNullableWithValue(m.Enabled.ValueBool()),
		Destination: nullable.NewNullableWithValue(api.RouteUpdateDestination(destination)),
		Settings:    nullable.NewNullableWithValue(settings),
		Filter:      nullable.NewNullNullable[map[string]any](),
	}
	if m.Filter != nil {
		body.Filter = nullable.NewNullableWithValue(m.Filter.request())
	}
	return body
}

func (m *destinationRouteModel) destination() (string, map[string]any) {
	switch {
	case m.Slack != nil:
		return "slack", routeSettings(map[string]types.String{"channel": m.Slack.Channel, "channel_name": m.Slack.ChannelName})
	case m.Email != nil:
		return "email", map[string]any{"recipients": slices.Sorted(slices.Values(m.Email.Recipients))}
	case m.Webhook != nil:
		return "webhook", routeSettings(map[string]types.String{"url": m.Webhook.URL})
	case m.Linear != nil:
		return "linear", routeSettings(map[string]types.String{
			"teamId": m.Linear.TeamID, "team_name": m.Linear.TeamName,
			"projectId": m.Linear.ProjectID, "project_name": m.Linear.ProjectName,
		})
	case m.Jira != nil:
		return "jira", routeSettings(map[string]types.String{
			"projectKey": m.Jira.ProjectKey, "issueType": m.Jira.IssueType, "cloudId": m.Jira.CloudID,
			"priorityId": m.Jira.PriorityID, "priorityName": m.Jira.PriorityName, "doneTransitionName": m.Jira.DoneTransitionName,
		})
	}
	return "", map[string]any{}
}

func routeSettings(values map[string]types.String) map[string]any {
	settings := map[string]any{}
	for name, value := range values {
		if !value.IsNull() {
			settings[name] = value.ValueString()
		}
	}
	return settings
}

func (f *destinationRouteFilter) request() map[string]any {
	conditions := make([]any, len(f.Conditions))
	for i, condition := range f.Conditions {
		var value any = condition.Value.ValueInt64()
		if condition.Value.IsNull() {
			value = slices.Sorted(slices.Values(condition.Values))
		}
		conditions[i] = map[string]any{"field": condition.Field.ValueString(), "operator": condition.Operator.ValueString(), "value": value}
	}
	return map[string]any{"mode": f.Mode.ValueString(), "conditions": conditions}
}

// model returns false for a route to a destination that this resource doesn't have.
func (r *destinationRouteResource) model(route api.RouteResponse) (*destinationRouteModel, bool) {
	model := &destinationRouteModel{
		ID: types.StringValue(route.RouteId), Name: types.StringValue(route.Name), Enabled: types.BoolValue(route.Enabled),
		Tenant: types.StringValue(r.tenant.Endpoint()),
	}
	setting := func(name string) types.String {
		if value, ok := route.Settings[name].(string); ok {
			return types.StringValue(value)
		}
		return types.StringNull()
	}
	switch route.Destination {
	case "slack":
		model.Slack = &destinationRouteSlack{Channel: setting("channel"), ChannelName: setting("channel_name")}
	case "email":
		model.Email = &destinationRouteEmail{Recipients: routeStrings(route.Settings["recipients"])}
	case "webhook":
		model.Webhook = &destinationRouteWebhook{URL: setting("url")}
	case "linear":
		model.Linear = &destinationRouteLinear{
			TeamID: setting("teamId"), TeamName: setting("team_name"),
			ProjectID: setting("projectId"), ProjectName: setting("project_name"),
		}
	case "jira":
		model.Jira = &destinationRouteJira{
			ProjectKey: setting("projectKey"), IssueType: setting("issueType"), CloudID: setting("cloudId"),
			PriorityID: setting("priorityId"), PriorityName: setting("priorityName"), DoneTransitionName: setting("doneTransitionName"),
		}
	default:
		return nil, false
	}
	if filter, err := route.Filter.Get(); err == nil {
		model.Filter = routeFilter(filter)
	}
	return model, true
}

func routeFilter(filter map[string]any) *destinationRouteFilter {
	mode, _ := filter["mode"].(string)
	conditions, _ := filter["conditions"].([]any)
	model := &destinationRouteFilter{Mode: types.StringValue(mode), Conditions: make([]destinationRouteCondition, len(conditions))}
	for i, item := range conditions {
		condition, _ := item.(map[string]any)
		field, _ := condition["field"].(string)
		operator, _ := condition["operator"].(string)
		model.Conditions[i] = destinationRouteCondition{Field: types.StringValue(field), Operator: types.StringValue(operator)}
		if score, ok := condition["value"].(float64); ok {
			model.Conditions[i].Value = types.Int64Value(int64(score))
		} else {
			model.Conditions[i].Values = routeStrings(condition["value"])
		}
	}
	return model
}

// routeStrings leaves out repeated values, which a set in Terraform can't hold.
func routeStrings(value any) []string {
	items, _ := value.([]any)
	texts := make([]string, 0, len(items))
	for _, item := range items {
		if text, ok := item.(string); ok && !slices.Contains(texts, text) {
			texts = append(texts, text)
		}
	}
	return texts
}
