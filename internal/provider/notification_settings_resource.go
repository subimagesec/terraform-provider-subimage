package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"regexp"
	"slices"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/oapi-codegen/nullable"

	"github.com/subimagesec/terraform-provider-subimage/internal/client"
	"github.com/subimagesec/terraform-provider-subimage/internal/client/api"
)

const (
	notificationSettingsPath = "/api/notifications/settings"
	// A tenant has only one of these, so an import needs no ID of its own.
	notificationSettingsID = "settings"
)

var errNotificationSettingsAnswer = errors.New("the API answered without the notification settings")

var (
	_ resource.ResourceWithConfigure   = (*notificationSettingsResource)(nil)
	_ resource.ResourceWithModifyPlan  = (*notificationSettingsResource)(nil)
	_ resource.ResourceWithImportState = (*notificationSettingsResource)(nil)
)

type notificationSettingsResource struct{ tenant *tenant }

type notificationSettingsModel struct {
	Slack           *notificationSettingsSlack   `tfsdk:"slack"`
	Email           *notificationSettingsEmail   `tfsdk:"email"`
	Webhook         *notificationSettingsWebhook `tfsdk:"webhook"`
	StaleAfterHours types.Int64                  `tfsdk:"stale_after_hours"`
	Tenant          types.String                 `tfsdk:"tenant"`
}

type notificationSettingsSlack struct {
	Enabled  types.Bool `tfsdk:"enabled"`
	Channels []string   `tfsdk:"channels"`
}

type notificationSettingsEmail struct {
	Enabled    types.Bool `tfsdk:"enabled"`
	Recipients []string   `tfsdk:"recipients"`
}

type notificationSettingsWebhook struct {
	Enabled types.Bool   `tfsdk:"enabled"`
	URL     types.String `tfsdk:"url"`
}

func newNotificationSettingsResource() resource.Resource { return &notificationSettingsResource{} }

func (r *notificationSettingsResource) Metadata(_ context.Context, request resource.MetadataRequest, response *resource.MetadataResponse) {
	response.TypeName = request.ProviderTypeName + "_notification_settings"
}

func (r *notificationSettingsResource) Schema(_ context.Context, _ resource.SchemaRequest, response *resource.SchemaResponse) {
	enabled := schema.BoolAttribute{
		Optional: true, Computed: true, Default: booldefault.StaticBool(true),
		MarkdownDescription: "Whether Subimage sends notifications here. Defaults to `true`.",
	}
	texts := func(description string) schema.SetAttribute {
		return schema.SetAttribute{
			Required: true, ElementType: types.StringType, MarkdownDescription: description,
			Validators: []validator.Set{setvalidator.SizeAtLeast(1), setvalidator.ValueStringsAre(stringvalidator.LengthAtLeast(1))},
		}
	}
	response.Schema = schema.Schema{
		MarkdownDescription: "Where Subimage sends notifications about your configurations, such as a sync that fails or data that is out of date. To send issues, use `subimage_destination_route`.\n\n" +
			"A tenant has one set of these settings, so use this resource once for each tenant. If you leave out `slack`, `email`, or `webhook`, Subimage sends nothing there.\n\n" +
			"If somebody already set up notifications in Subimage, import the settings. Terraform doesn't overwrite them when it creates this resource.\n\n" +
			"If you delete this resource, Subimage keeps the settings, and Terraform stops managing them. To stop the notifications, apply the resource without `slack`, `email`, and `webhook` first.\n\n" +
			"The API client needs the admin role, both to plan and to apply.",
		Attributes: map[string]schema.Attribute{
			"slack": schema.SingleNestedAttribute{
				Optional:            true,
				MarkdownDescription: "Posts messages to Slack. Connect Slack to Subimage first.",
				Attributes: map[string]schema.Attribute{
					"enabled":  enabled,
					"channels": texts("Names or IDs of the channels, such as `#security-alerts` or `C0123456789`."),
				},
			},
			"email": schema.SingleNestedAttribute{
				Optional:            true,
				MarkdownDescription: "Sends emails.",
				Attributes: map[string]schema.Attribute{
					"enabled":    enabled,
					"recipients": texts("Email addresses to send to."),
				},
			},
			"webhook": schema.SingleNestedAttribute{
				Optional:            true,
				MarkdownDescription: "Sends each notification to an address of yours, in a `POST` request. To sign the requests, create a signing secret in Subimage. Terraform doesn't change that secret.",
				Attributes: map[string]schema.Attribute{
					"enabled": enabled,
					"url": schema.StringAttribute{
						Required:            true,
						Sensitive:           true,
						MarkdownDescription: "Public `https://` address to send to. Terraform hides it in its output, because it can hold a token, and keeps it in the state.",
						Validators:          []validator.String{stringvalidator.RegexMatches(regexp.MustCompile(`^https://`), "must start with https://")},
					},
				},
			},
			"stale_after_hours": schema.Int64Attribute{
				Optional: true, Computed: true, Default: int64default.StaticInt64(24),
				MarkdownDescription: "Hours that a scheduled configuration can go without a successful run before Subimage sends a notification, from 1 to 720. Defaults to `24`.",
				Validators:          []validator.Int64{int64validator.Between(1, 720)},
			},
			"tenant": tenantAttribute(),
		},
	}
}

func (r *notificationSettingsResource) Configure(_ context.Context, request resource.ConfigureRequest, _ *resource.ConfigureResponse) {
	// Terraform also validates resources before it configures the provider.
	r.tenant, _ = request.ProviderData.(*tenant)
}

func (r *notificationSettingsResource) ModifyPlan(ctx context.Context, request resource.ModifyPlanRequest, response *resource.ModifyPlanResponse) {
	response.Diagnostics.Append(r.checkVersion(ctx)...)
	if request.Plan.Raw.IsNull() {
		response.Diagnostics.AddWarning("Subimage keeps the notification settings",
			"Terraform stops managing the settings, and Subimage keeps sending notifications. To stop them, apply the resource without slack, email, and webhook first.")
	}
}

func (r *notificationSettingsResource) Create(ctx context.Context, request resource.CreateRequest, response *resource.CreateResponse) {
	var plan notificationSettingsModel
	response.Diagnostics.Append(request.Plan.Get(ctx, &plan)...)
	if response.Diagnostics.HasError() {
		return
	}
	current, err := r.get(ctx)
	if err != nil {
		response.Diagnostics.AddError("Can't read the notification settings", err.Error())
		return
	}
	held := r.model(*current)
	unset := notificationSettingsModel{StaleAfterHours: types.Int64Value(24)}
	if !held.equal(&unset) && !held.equal(&plan) {
		response.Diagnostics.AddError("The tenant already has notification settings",
			"Somebody set up notifications in this tenant, and nothing was overwritten. Import the settings, and then run terraform plan to see the difference.")
		return
	}
	r.put(ctx, plan, current.Revision, response.State.Set, &response.Diagnostics)
}

func (r *notificationSettingsResource) Read(ctx context.Context, request resource.ReadRequest, response *resource.ReadResponse) {
	var address types.String
	response.Diagnostics.Append(request.State.GetAttribute(ctx, path.Root("tenant"), &address)...)
	response.Diagnostics.Append(r.tenant.checkState(address)...)
	if response.Diagnostics.HasError() {
		return
	}
	response.Diagnostics.Append(r.checkVersion(ctx)...)
	if response.Diagnostics.HasError() {
		return
	}
	settings, err := r.get(ctx)
	if err != nil {
		response.Diagnostics.AddError("Can't read the notification settings", err.Error())
		return
	}
	response.Diagnostics.Append(response.State.Set(ctx, r.model(*settings))...)
}

func (r *notificationSettingsResource) Update(ctx context.Context, request resource.UpdateRequest, response *resource.UpdateResponse) {
	var plan, state notificationSettingsModel
	response.Diagnostics.Append(request.Plan.Get(ctx, &plan)...)
	response.Diagnostics.Append(request.State.Get(ctx, &state)...)
	response.Diagnostics.Append(r.tenant.checkState(state.Tenant)...)
	if response.Diagnostics.HasError() {
		return
	}
	current, err := r.get(ctx)
	if err != nil {
		response.Diagnostics.AddError("Can't read the notification settings", err.Error())
		return
	}
	if !r.model(*current).equal(&state) {
		addNotificationSettingsChanged(&response.Diagnostics)
		return
	}
	r.put(ctx, plan, current.Revision, response.State.Set, &response.Diagnostics)
}

// Delete only removes the settings from the state, because a tenant always has them.
func (r *notificationSettingsResource) Delete(ctx context.Context, request resource.DeleteRequest, response *resource.DeleteResponse) {
	var address types.String
	response.Diagnostics.Append(request.State.GetAttribute(ctx, path.Root("tenant"), &address)...)
	response.Diagnostics.Append(r.tenant.checkState(address)...)
}

func (r *notificationSettingsResource) ImportState(ctx context.Context, request resource.ImportStateRequest, response *resource.ImportStateResponse) {
	if request.ID != notificationSettingsID {
		response.Diagnostics.AddError("Not the ID of the notification settings", fmt.Sprintf("A tenant has one set of notification settings. Use %q as the ID.", notificationSettingsID))
		return
	}
	response.Diagnostics.Append(response.State.SetAttribute(ctx, path.Root("tenant"), r.tenant.Endpoint())...)
}

// checkVersion also stops for a version of Subimage that has the path, but no
// revision to keep one change from overwriting another.
func (r *notificationSettingsResource) checkVersion(ctx context.Context) diag.Diagnostics {
	return r.tenant.checkPath(ctx, notificationSettingsPath, func(ctx context.Context, _ string) (bool, error) {
		found, err := r.tenant.NotificationsGetSettingsWithResponse(ctx)
		if client.IsNotFound(err) {
			return false, nil
		}
		// The request that needs the permission reports a missing role better.
		var refusal *client.Error
		if errors.As(err, &refusal) && refusal.StatusCode == http.StatusForbidden {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(found.Body, &fields); err != nil {
			return false, errNotificationSettingsAnswer
		}
		return fields["revision"] != nil, nil
	})
}

func (r *notificationSettingsResource) get(ctx context.Context) (*api.NotificationSettingsResponse, error) {
	found, err := r.tenant.NotificationsGetSettingsWithResponse(ctx)
	if err != nil {
		return nil, err
	}
	if found.JSON200 == nil {
		return nil, errNotificationSettingsAnswer
	}
	return found.JSON200, nil
}

func (r *notificationSettingsResource) put(ctx context.Context, plan notificationSettingsModel, revision int, set func(context.Context, any) diag.Diagnostics, diagnostics *diag.Diagnostics) {
	body := plan.request()
	body.ExpectedRevision = nullable.NewNullableWithValue(revision)
	var saved *api.NotificationSettingsResponse
	updated, err := r.tenant.NotificationsUpdateSettingsWithResponse(ctx, body)
	switch {
	case err == nil:
		saved = updated.JSON200
		if saved == nil {
			err = errNotificationSettingsAnswer
		}
	case client.HasCode(err, "notification_settings_changed"):
		// When an answer is lost, the client sends the request again, and the first
		// one has already moved the revision.
		saved, err = r.get(ctx)
		if err == nil && !r.model(*saved).equal(&plan) {
			addNotificationSettingsChanged(diagnostics)
			return
		}
	}
	if err != nil {
		detail := err.Error()
		if client.MayHaveApplied(err) {
			detail += "\n\nSubimage may have saved the change anyway. Run terraform plan again to see what is left to change."
		}
		diagnostics.AddError("Can't save the notification settings", detail)
		return
	}
	for _, channel := range []struct {
		name    string
		enabled bool
		problem nullable.Nullable[string]
	}{
		{"Slack", saved.Slack.Enabled, saved.Slack.DeliveryError},
		{"email", saved.Email.Enabled, saved.Email.DeliveryError},
	} {
		if problem, err := channel.problem.Get(); err == nil && channel.enabled {
			diagnostics.AddWarning(fmt.Sprintf("Subimage can't send notifications by %s yet", channel.name), problem)
		}
	}
	diagnostics.Append(set(ctx, r.model(*saved))...)
}

func addNotificationSettingsChanged(diagnostics *diag.Diagnostics) {
	diagnostics.AddError("The notification settings changed after the plan",
		"Somebody changed the settings outside this run, and nothing was overwritten. Run terraform plan again to see the difference.")
}

func (m *notificationSettingsModel) equal(other *notificationSettingsModel) bool {
	return reflect.DeepEqual(m.request(), other.request())
}

// request returns the model as the API takes it. Sets are sorted, so that two
// requests for the same settings are equal.
func (m *notificationSettingsModel) request() api.NotificationSettingsRequest {
	channels, recipients, hours := []string{}, []string{}, int(m.StaleAfterHours.ValueInt64())
	body := api.NotificationSettingsRequest{StaleAfterHours: &hours}
	body.Slack.Channels, body.Email.Recipients = &channels, &recipients
	body.Webhook.Url = nullable.NewNullNullable[string]()
	if m.Slack != nil {
		body.Slack.Enabled = m.Slack.Enabled.ValueBool()
		channels = append(channels, slices.Sorted(slices.Values(m.Slack.Channels))...)
	}
	if m.Email != nil {
		body.Email.Enabled = m.Email.Enabled.ValueBool()
		recipients = append(recipients, slices.Sorted(slices.Values(m.Email.Recipients))...)
	}
	if m.Webhook != nil {
		body.Webhook.Enabled = m.Webhook.Enabled.ValueBool()
		if !m.Webhook.URL.IsNull() {
			body.Webhook.Url = nullable.NewNullableWithValue(m.Webhook.URL.ValueString())
		}
	}
	return body
}

// model leaves out a channel that is off and has nowhere to send, as code without
// its block does.
func (r *notificationSettingsResource) model(settings api.NotificationSettingsResponse) *notificationSettingsModel {
	model := &notificationSettingsModel{
		StaleAfterHours: types.Int64Value(int64(settings.StaleAfterHours)),
		Tenant:          types.StringValue(r.tenant.Endpoint()),
	}
	unique := func(texts *[]string) []string {
		if texts == nil {
			return []string{}
		}
		return slices.Compact(slices.Sorted(slices.Values(*texts)))
	}
	if channels := unique(settings.Slack.Channels); settings.Slack.Enabled || len(channels) > 0 {
		model.Slack = &notificationSettingsSlack{Enabled: types.BoolValue(settings.Slack.Enabled), Channels: channels}
	}
	if recipients := unique(settings.Email.Recipients); settings.Email.Enabled || len(recipients) > 0 {
		model.Email = &notificationSettingsEmail{Enabled: types.BoolValue(settings.Email.Enabled), Recipients: recipients}
	}
	if url, err := settings.Webhook.Url.Get(); err == nil {
		model.Webhook = &notificationSettingsWebhook{Enabled: types.BoolValue(settings.Webhook.Enabled), URL: types.StringValue(url)}
	} else if settings.Webhook.Enabled {
		model.Webhook = &notificationSettingsWebhook{Enabled: types.BoolValue(true)}
	}
	return model
}
