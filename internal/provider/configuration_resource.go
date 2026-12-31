package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/oapi-codegen/nullable"

	"github.com/subimagesec/terraform-provider-subimage/internal/client"
	"github.com/subimagesec/terraform-provider-subimage/internal/client/api"
)

const configurationList = "/api/configurations"

// The API refuses to delete a configuration during a run, and a run can take
// hours. Tests shorten these.
var (
	configurationRunLimit = 10 * time.Minute
	configurationRunPoll  = 10 * time.Second
)

var (
	_ resource.ResourceWithConfigure      = (*configurationResource)(nil)
	_ resource.ResourceWithImportState    = (*configurationResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*configurationResource)(nil)
	_ resource.ResourceWithValidateConfig = (*configurationResource)(nil)
)

type configurationResource struct {
	tenant *tenant
}

func newConfigurationResource() resource.Resource { return &configurationResource{} }

type configurationModel struct {
	ID               types.String  `tfsdk:"id"`
	Tenant           types.String  `tfsdk:"tenant"`
	Type             types.String  `tfsdk:"type"`
	Enabled          types.Bool    `tfsdk:"enabled"`
	Settings         types.Dynamic `tfsdk:"settings"`
	CredentialIDs    types.Map     `tfsdk:"credential_ids"`
	TargetOutpostIDs types.Map     `tfsdk:"target_outpost_ids"`
	Computed         types.Dynamic `tfsdk:"computed"`
}

// configurationMemory is what the provider keeps in private state, next to the
// values that the user sees.
type configurationMemory struct {
	// Revision is the one that the plan is based on. An update that finds another
	// one stops, so it can't overwrite somebody's change.
	Revision int `json:"revision"`
	// Saved holds each managed setting as the server returned it. The server can
	// rewrite a value, so the user's own form can't tell whether somebody changed it.
	Saved settings `json:"saved"`
	// Imported stays true until the first update. Until then, the provider can't
	// know which settings are in the code, so the state holds every one that differs
	// from its default.
	Imported bool `json:"imported"`
}

const configurationMemoryKey = "configuration"

type privateState interface {
	GetKey(context.Context, string) ([]byte, diag.Diagnostics)
	SetKey(context.Context, string, []byte) diag.Diagnostics
}

func readMemory(ctx context.Context, private privateState) (configurationMemory, diag.Diagnostics) {
	var memory configurationMemory
	raw, diagnostics := private.GetKey(ctx, configurationMemoryKey)
	if raw != nil {
		if err := json.Unmarshal(raw, &memory); err != nil {
			diagnostics.AddError("Can't read the private state of this configuration", err.Error())
		}
	}
	return memory, diagnostics
}

func (m configurationMemory) write(ctx context.Context, private privateState) diag.Diagnostics {
	raw, err := json.Marshal(m)
	if err != nil {
		return diag.Diagnostics{diag.NewErrorDiagnostic("Can't write the private state of this configuration", err.Error())}
	}
	return private.SetKey(ctx, configurationMemoryKey, raw)
}

func (r *configurationResource) Metadata(_ context.Context, request resource.MetadataRequest, response *resource.MetadataResponse) {
	response.TypeName = request.ProviderTypeName + "_configuration"
}

func (r *configurationResource) Schema(_ context.Context, _ resource.SchemaRequest, response *resource.SchemaResponse) {
	response.Schema = schema.Schema{
		MarkdownDescription: "Tells Subimage to read one source, such as a set of AWS accounts or Kubernetes clusters.\n\n" +
			"The API client needs the admin role to apply, and the viewer role to plan.\n\n" +
			"A change takes effect at the next scheduled run. Terraform doesn't start a run.\n\n" +
			"To move a cluster from one configuration to another, apply twice. First add it to the new configuration, and check in Subimage that the new configuration is ready. Then remove it from the old one. While both list the cluster, only one of them reads it. In a single apply, the cluster can be in neither for a moment, and a run that ends then deletes the cluster's data.\n\n" +
			"To delete a configuration, Terraform turns it off, and waits up to 10 minutes for a run to end. If somebody changed the configuration after the plan, Terraform stops and asks for a new plan. Subimage keeps the credentials and the outposts.\n\n" +
			"If somebody deletes the configuration outside Terraform, the next plan creates it again.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "ID of the configuration. Use it to import the configuration.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"tenant": tenantAttribute(),
			"type": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "What the configuration reads. This version of the provider accepts `" + strings.Join(slices.Sorted(maps.Keys(configurationTypes)), "`, `") + "`. Another type replaces the configuration.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"enabled": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
				MarkdownDescription: "Whether Subimage runs the configuration. Defaults to `true`.",
			},
			"settings": schema.DynamicAttribute{
				Optional: true,
				MarkdownDescription: "Settings of the configuration's type, as an object:\n\n" +
					"  - `aws.accounts` reads the accounts in `account_ids`, a list of strings. To read every active account of an organization instead, leave out `account_ids`, set `scan_all_active_organization_accounts` to `true`, and use a credential that has the organization's management account. The other settings are optional. To limit the `regions`, also set `regions_enforced_by_scp` to `true`, which confirms that a service control policy denies every other region.\n" +
					"  - `kubernetes.self_managed` reads the clusters in `clusters`, a list of objects that each have a `name`.\n\n" +
					"  Terraform manages only the settings that you write here, and ignores the others. If you add a setting that somebody already changed in Subimage, the plan warns that the apply replaces it. A setting that you remove, or set to null, goes back to its default. A list is one value: Terraform replaces all of it. After an import, the state holds every setting that differs from its default, so the first plan shows those that your code leaves out, and the apply resets them.",
			},
			"credential_ids": schema.MapAttribute{
				Optional:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "ID of the credential in each slot, by the slot's name. Terraform empties a slot that you remove, and ignores a slot that was never here. After an import, the state holds every slot that has a credential, so the first plan shows those that your code leaves out, and the apply empties them. `aws.accounts` needs a credential of the type `aws.scan_role` in the slot `read`. `kubernetes.self_managed` has no slots.",
			},
			"target_outpost_ids": schema.MapAttribute{
				Optional:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "Only for `kubernetes.self_managed`. For the private EKS clusters of `aws.accounts`, check the outposts in Subimage: Terraform ignores them.\n\n  ID of the outpost that reaches each cluster, by the cluster's name. The clusters must be in `settings`. The map is one value: Terraform replaces all of it. Without this argument, Terraform ignores the outposts that the configuration has. After an import, the state holds them, so if your code leaves out this argument, the first plan shows that, and the apply clears them.",
			},
			"computed": schema.DynamicAttribute{
				Computed:            true,
				MarkdownDescription: "Settings that Subimage sets itself, as an object. It's empty for `aws.accounts` and `kubernetes.self_managed`.",
			},
		},
	}
}

func (r *configurationResource) Configure(_ context.Context, request resource.ConfigureRequest, _ *resource.ConfigureResponse) {
	// Terraform validates code before it configures the provider.
	r.tenant, _ = request.ProviderData.(*tenant)
}

func (r *configurationResource) ValidateConfig(ctx context.Context, request resource.ValidateConfigRequest, response *resource.ValidateConfigResponse) {
	var config configurationModel
	response.Diagnostics.Append(request.Config.Get(ctx, &config)...)
	if response.Diagnostics.HasError() {
		return
	}
	if !config.Type.IsUnknown() {
		if _, supported := configurationTypes[config.Type.ValueString()]; !supported {
			response.Diagnostics.AddAttributeError(path.Root("type"), "Configuration type isn't supported yet", unsupportedType(config.Type.ValueString()))
		} else if !configurationTypes[config.Type.ValueString()].clusterOutposts && !config.TargetOutpostIDs.IsNull() && !config.TargetOutpostIDs.IsUnknown() {
			response.Diagnostics.AddAttributeError(path.Root("target_outpost_ids"), "This type has no target_outpost_ids",
				fmt.Sprintf("A configuration of the type %s doesn't list the clusters that it finds. Remove target_outpost_ids.", config.Type.ValueString()))
		}
	}
	if _, _, err := settingValues(config.Settings); err != nil {
		response.Diagnostics.AddAttributeError(path.Root("settings"), "Invalid settings", err.Error())
	}
	for name, ids := range map[string]types.Map{"credential_ids": config.CredentialIDs, "target_outpost_ids": config.TargetOutpostIDs} {
		for key, id := range ids.Elements() {
			if !id.IsUnknown() && (id.IsNull() || id.Equal(types.StringValue(""))) {
				response.Diagnostics.AddAttributeError(path.Root(name).AtMapKey(key), "Missing ID", fmt.Sprintf("%s has no ID for %s. Give it an ID, or leave it out.", name, key))
			}
		}
	}
}

func unsupportedType(typeID string) string {
	return fmt.Sprintf("This version of the provider can't manage a configuration of the type %q. It supports: %s.", typeID, supportedTypes())
}

func (r *configurationResource) ModifyPlan(ctx context.Context, request resource.ModifyPlanRequest, response *resource.ModifyPlanResponse) {
	if request.Plan.Raw.IsNull() {
		response.Diagnostics.Append(r.planDelete(ctx, request.State, response.Private)...)
		return
	}
	response.Diagnostics.Append(r.tenant.checkVersion(ctx, configurationList)...)
	var plan configurationModel
	response.Diagnostics.Append(request.Plan.Get(ctx, &plan)...)
	if response.Diagnostics.HasError() || plan.Type.IsUnknown() {
		return
	}
	form, diagnostics := r.form(ctx, plan.Type.ValueString())
	response.Diagnostics.Append(diagnostics...)
	if response.Diagnostics.HasError() {
		return
	}
	planned, known, err := parseSettings(plan.Settings)
	if err != nil {
		response.Diagnostics.AddAttributeError(path.Root("settings"), "Invalid settings", err.Error())
		return
	}
	if known {
		for _, problem := range form.check(planned) {
			response.Diagnostics.AddAttributeError(path.Root("settings"), "Invalid settings", problem)
		}
		// Not an error, because a new version of Subimage can drop a value that worked.
		if unlisted := form.unlisted(planned); len(unlisted) > 0 {
			response.Diagnostics.AddAttributeWarning(path.Root("settings"), "Subimage doesn't know some of the values",
				fmt.Sprintf("Subimage ignores or refuses these values. If it ignores every value of a setting, it uses the default, which can read more than you want. Check their spelling:\n%s", strings.Join(unlisted, "\n")))
		}
	}
	if response.Diagnostics.HasError() || request.State.Raw.IsNull() {
		return
	}

	var state configurationModel
	response.Diagnostics.Append(request.State.Get(ctx, &state)...)
	memory, diagnostics := readMemory(ctx, request.Private)
	response.Diagnostics.Append(diagnostics...)
	if response.Diagnostics.HasError() || !plan.Type.Equal(state.Type) {
		return
	}
	response.Diagnostics.Append(r.warnAboutReplacedValues(ctx, form, plan, state)...)
	if response.Diagnostics.HasError() || !known {
		return
	}
	othersEqual := plan.Enabled.Equal(state.Enabled) && plan.CredentialIDs.Equal(state.CredentialIDs) && plan.TargetOutpostIDs.Equal(state.TargetOutpostIDs)
	if !plan.Settings.Equal(state.Settings) {
		saved, _, _ := parseSettings(state.Settings)
		if state.Settings.IsNull() || plan.Settings.IsNull() || !form.sameSettings(saved, planned, memory.Imported) {
			return
		}
		// The first update after an import records which settings are in the code, so
		// it needs the code's own form.
		if memory.Imported && !othersEqual {
			return
		}
	}
	// The settings mean the same, and Terraform lets a provider keep the form that is
	// in the state. The framework compared only the form, so it planned new computed
	// values too.
	if othersEqual {
		response.Plan.Raw = request.State.Raw
		return
	}
	response.Diagnostics.Append(response.Plan.SetAttribute(ctx, path.Root("settings"), state.Settings)...)
}

// planDelete bases the delete on the configuration as it is now. Terraform 1.11 plans
// a delete with the revision from before its refresh, so after any change in Subimage,
// every delete would stop and ask for another plan.
func (r *configurationResource) planDelete(ctx context.Context, prior tfsdk.State, private privateState) diag.Diagnostics {
	var state configurationModel
	diagnostics := prior.Get(ctx, &state)
	diagnostics.Append(r.tenant.checkState(state.Tenant)...)
	if diagnostics.HasError() {
		return diagnostics
	}
	diagnostics.Append(r.tenant.checkVersion(ctx, configurationList)...)
	memory, problems := readMemory(ctx, private)
	diagnostics.Append(problems...)
	if diagnostics.HasError() {
		return diagnostics
	}
	id := state.ID.ValueString()
	found, err := r.tenant.ConfigurationsGetConfigurationWithResponse(ctx, id)
	if client.IsNotFound(err) {
		return diagnostics
	}
	if err != nil {
		diagnostics.AddError("Can't read the configuration", err.Error())
		return diagnostics
	}
	if found.JSON200.Revision == memory.Revision {
		return diagnostics
	}
	diagnostics.AddWarning("The configuration changed in Subimage",
		fmt.Sprintf("%s changed after Terraform last saved it. This plan deletes it anyway. Before you apply, check in Subimage that you don't need it.", id))
	memory.Revision = found.JSON200.Revision
	diagnostics.Append(memory.write(ctx, private)...)
	return diagnostics
}

func (r *configurationResource) Create(ctx context.Context, request resource.CreateRequest, response *resource.CreateResponse) {
	var plan configurationModel
	response.Diagnostics.Append(request.Plan.Get(ctx, &plan)...)
	if response.Diagnostics.HasError() {
		return
	}
	form, diagnostics := r.form(ctx, plan.Type.ValueString())
	response.Diagnostics.Append(diagnostics...)
	if response.Diagnostics.HasError() {
		return
	}
	// Terraform plans again when it knows every value, so these were checked.
	values, _, _ := parseSettings(plan.Settings)
	body := api.ConfigurationCreateRequest{
		TypeId:  plan.Type.ValueString(),
		Enabled: plan.Enabled.ValueBoolPointer(),
		State:   (*map[string]any)(&values),
	}
	if !plan.CredentialIDs.IsNull() {
		body.Bindings = bindingChanges(nil, stringsOf(plan.CredentialIDs))
	}
	if !plan.TargetOutpostIDs.IsNull() {
		body.TargetOutpostIds = nullable.NewNullableWithValue(stringsOf(plan.TargetOutpostIDs))
	}
	created, err := r.tenant.ConfigurationsCreateConfigurationWithResponse(ctx,
		&api.ConfigurationsCreateConfigurationParams{IdempotencyKey: client.NewIdempotencyKey()}, body)
	if err != nil {
		detail := explainConfigurationError(err)
		if client.MayHaveApplied(err) {
			detail += "\n\nSubimage can have created the configuration anyway. Look for it in Subimage before you apply again, and import it if it's there."
		}
		response.Diagnostics.AddError("Can't create the configuration", detail)
		return
	}
	response.Diagnostics.Append(r.save(ctx, &plan, form, created.JSON201, &response.State, response.Private)...)
}

func (r *configurationResource) Read(ctx context.Context, request resource.ReadRequest, response *resource.ReadResponse) {
	var state configurationModel
	response.Diagnostics.Append(request.State.Get(ctx, &state)...)
	response.Diagnostics.Append(r.tenant.checkState(state.Tenant)...)
	if response.Diagnostics.HasError() {
		return
	}
	response.Diagnostics.Append(r.tenant.checkVersion(ctx, configurationList)...)
	memory, diagnostics := readMemory(ctx, request.Private)
	response.Diagnostics.Append(diagnostics...)
	if response.Diagnostics.HasError() {
		return
	}
	found, err := r.tenant.ConfigurationsGetConfigurationWithResponse(ctx, state.ID.ValueString())
	if client.IsNotFound(err) {
		response.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		response.Diagnostics.AddError("Can't read the configuration", err.Error())
		return
	}
	current := found.JSON200
	if _, supported := configurationTypes[current.TypeId]; !supported {
		response.Diagnostics.AddError("Configuration type isn't supported yet", unsupportedType(current.TypeId))
		return
	}
	form, diagnostics := r.form(ctx, current.TypeId)
	response.Diagnostics.Append(diagnostics...)
	if response.Diagnostics.HasError() {
		return
	}

	// Only an import has no type yet.
	if state.Type.IsNull() {
		memory.Imported = true
	}
	if memory.Imported {
		state.Settings, memory.Saved = importedSettings(form, current.State)
		state.CredentialIDs = mapOrNull(slotsOf(current.Bindings))
		if configurationTypes[current.TypeId].clusterOutposts {
			state.TargetOutpostIDs = mapOrNull(outpostsOf(current))
		}
	} else {
		state.Settings, memory.Saved = refreshedSettings(form, state.Settings, memory.Saved, current.State)
		state.CredentialIDs = refreshedSlots(state.CredentialIDs, slotsOf(current.Bindings))
		if !state.TargetOutpostIDs.IsNull() {
			state.TargetOutpostIDs = mapOf(outpostsOf(current))
		}
	}
	memory.Revision = current.Revision
	state.Type = types.StringValue(current.TypeId)
	state.Enabled = types.BoolValue(current.Enabled)
	state.Tenant = types.StringValue(r.tenant.Endpoint())
	state.Computed = computedSettings(form, current.State)
	response.Diagnostics.Append(response.State.Set(ctx, &state)...)
	response.Diagnostics.Append(memory.write(ctx, response.Private)...)
}

func (r *configurationResource) Update(ctx context.Context, request resource.UpdateRequest, response *resource.UpdateResponse) {
	var plan, state configurationModel
	response.Diagnostics.Append(request.Plan.Get(ctx, &plan)...)
	response.Diagnostics.Append(request.State.Get(ctx, &state)...)
	response.Diagnostics.Append(r.tenant.checkState(state.Tenant)...)
	memory, diagnostics := readMemory(ctx, request.Private)
	response.Diagnostics.Append(diagnostics...)
	if response.Diagnostics.HasError() {
		return
	}
	form, diagnostics := r.form(ctx, plan.Type.ValueString())
	response.Diagnostics.Append(diagnostics...)
	if response.Diagnostics.HasError() {
		return
	}
	values, _, _ := parseSettings(plan.Settings)

	body := api.ConfigurationPatchRequest{ExpectedRevision: nullable.NewNullableWithValue(memory.Revision)}
	if !plan.Enabled.Equal(state.Enabled) {
		body.Enabled = nullable.NewNullableWithValue(plan.Enabled.ValueBool())
	}
	if !plan.CredentialIDs.Equal(state.CredentialIDs) {
		body.Bindings = bindingChanges(stringsOf(state.CredentialIDs), stringsOf(plan.CredentialIDs))
	}
	// The API checks the clusters and their outposts against each other, so they go
	// together. It doesn't check settings that a request leaves out, so that a
	// configuration whose settings became invalid can still be turned off.
	if !plan.Settings.Equal(state.Settings) || !plan.TargetOutpostIDs.Equal(state.TargetOutpostIDs) {
		removed, _, _ := parseSettings(state.Settings)
		for name := range removed {
			if _, kept := values[name]; !kept {
				values[name] = nil
			}
		}
		body.State = (*map[string]any)(&values)
		if !plan.TargetOutpostIDs.IsNull() {
			body.TargetOutpostIds = nullable.NewNullableWithValue(stringsOf(plan.TargetOutpostIDs))
		} else if !state.TargetOutpostIDs.IsNull() {
			body.TargetOutpostIds = nullable.NewNullNullable[map[string]string]()
		}
	}
	updated, err := r.tenant.ConfigurationsPatchConfigurationWithResponse(ctx, state.ID.ValueString(), body)
	switch {
	case client.HasCode(err, "configuration_changed"):
		response.Diagnostics.AddError("The configuration changed after the plan",
			fmt.Sprintf("Somebody changed %s in Subimage since Terraform read it, so nothing was changed. Run terraform plan again, and check the difference.", state.ID.ValueString()))
	case err != nil:
		response.Diagnostics.AddError("Can't update the configuration", explainConfigurationError(err))
	default:
		response.Diagnostics.Append(r.save(ctx, &plan, form, updated.JSON200, &response.State, response.Private)...)
	}
}

func (r *configurationResource) Delete(ctx context.Context, request resource.DeleteRequest, response *resource.DeleteResponse) {
	var state configurationModel
	response.Diagnostics.Append(request.State.Get(ctx, &state)...)
	response.Diagnostics.Append(r.tenant.checkState(state.Tenant)...)
	if response.Diagnostics.HasError() {
		return
	}
	memory, diagnostics := readMemory(ctx, request.Private)
	response.Diagnostics.Append(diagnostics...)
	if response.Diagnostics.HasError() {
		return
	}
	id := state.ID.ValueString()
	keepCredentials := false
	for deadline := time.Now().Add(configurationRunLimit); ; {
		// While it's on, a new run could start as soon as the last one ends. A delete
		// takes no revision, so this request also finds a change that somebody made
		// after the plan, or during the wait.
		off, err := r.tenant.ConfigurationsPatchConfigurationWithResponse(ctx, id, api.ConfigurationPatchRequest{
			Enabled:          nullable.NewNullableWithValue(false),
			ExpectedRevision: nullable.NewNullableWithValue(memory.Revision),
		})
		switch {
		case client.IsNotFound(err):
			return
		case client.HasCode(err, "configuration_changed"):
			response.Diagnostics.AddError("The configuration changed after the plan",
				fmt.Sprintf("Somebody changed %s in Subimage since Terraform read it, so it wasn't deleted. Run terraform plan again, and check what would be deleted.", id))
			return
		case err != nil:
			response.Diagnostics.AddError("Can't turn off the configuration to delete it", err.Error())
			return
		}
		// If the delete stops, the next try starts from here.
		memory.Revision, state.Enabled = off.JSON200.Revision, types.BoolValue(false)
		response.Diagnostics.Append(response.State.Set(ctx, &state)...)
		response.Diagnostics.Append(memory.write(ctx, response.Private)...)

		_, err = r.tenant.ConfigurationsDeleteConfigurationWithResponse(ctx, id,
			&api.ConfigurationsDeleteConfigurationParams{DeleteOrphanedCredentials: &keepCredentials})
		if err == nil || client.IsNotFound(err) {
			return
		}
		if !client.HasCode(err, "run_active") {
			response.Diagnostics.AddError("Can't delete the configuration", err.Error())
			return
		}
		if time.Now().After(deadline) {
			response.Diagnostics.AddError("The configuration is still running",
				fmt.Sprintf("Subimage can't delete %s during a run, and the run didn't end within %s. The configuration is off, so no new run starts. Apply again when the run ends.", id, configurationRunLimit))
			return
		}
		select {
		case <-ctx.Done():
			response.Diagnostics.AddError("Stopped before the configuration was deleted",
				fmt.Sprintf("%s is off, and still exists. Apply again to delete it.", id))
			return
		case <-time.After(configurationRunPoll):
		}
	}
}

func (r *configurationResource) ImportState(ctx context.Context, request resource.ImportStateRequest, response *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), request, response)
}

// form returns the form of a type's settings. Only the first call for each type
// sends a request.
func (r *configurationResource) form(ctx context.Context, typeID string) (*settingsForm, diag.Diagnostics) {
	var diagnostics diag.Diagnostics
	form, err, _ := r.tenant.running.Do("form of "+typeID, func() (any, error) {
		if form, known := r.tenant.forms.Load(typeID); known {
			return form, nil
		}
		answer, err := r.tenant.ConfigurationsGetConfigurationTypeFormWithResponse(ctx, typeID)
		if err != nil {
			return nil, err
		}
		form := newSettingsForm(answer.JSON200)
		r.tenant.forms.Store(typeID, form)
		return form, nil
	})
	switch {
	case client.IsNotFound(err):
		diagnostics.AddAttributeError(path.Root("type"), "Your tenant needs a newer version of Subimage",
			fmt.Sprintf("%s doesn't have the configuration type %s. Nothing was changed. Ask Subimage support to update your tenant.", r.tenant.Endpoint(), typeID))
	case err != nil:
		diagnostics.AddError("Can't read the settings that the configuration type has", err.Error())
	default:
		return form.(*settingsForm), diagnostics
	}
	return nil, diagnostics
}

type stateWriter interface {
	Set(context.Context, any) diag.Diagnostics
}

// save records what a create or an update returned.
func (r *configurationResource) save(ctx context.Context, plan *configurationModel, form *settingsForm, saved *api.ConfigurationResponse, state stateWriter, private privateState) diag.Diagnostics {
	plan.ID = types.StringValue(saved.ConfigurationId)
	plan.Tenant = types.StringValue(r.tenant.Endpoint())
	plan.Computed = computedSettings(form, saved.State)
	diagnostics := state.Set(ctx, plan)

	memory := configurationMemory{Revision: saved.Revision, Saved: settings{}}
	managed, _, _ := parseSettings(plan.Settings)
	for name := range managed {
		memory.Saved[name] = saved.State[name]
	}
	diagnostics.Append(memory.write(ctx, private)...)
	diagnostics.Append(configurationWarnings(saved)...)
	return diagnostics
}

func configurationWarnings(saved *api.ConfigurationResponse) diag.Diagnostics {
	var diagnostics diag.Diagnostics
	if len(saved.Readiness.Reasons) > 0 {
		lines := make([]string, len(saved.Readiness.Reasons))
		for i, reason := range saved.Readiness.Reasons {
			lines[i] = "- " + reason.Message + " " + reason.Fix
		}
		diagnostics.AddWarning("Subimage can't run the configuration yet",
			fmt.Sprintf("%s was saved, but it isn't ready:\n%s", saved.ConfigurationId, strings.Join(lines, "\n")))
	}
	if saved.CoveredElsewhere != nil && len(*saved.CoveredElsewhere) > 0 {
		lines := make([]string, len(*saved.CoveredElsewhere))
		for i, covered := range *saved.CoveredElsewhere {
			lines[i] = fmt.Sprintf("- %s is read by %s.", covered.Target, covered.ConfigurationId)
		}
		detail := fmt.Sprintf("%s skips these for now:\n%s\n\nTo move them here, first check in Subimage that this configuration is on and ready. Then remove them from the other configuration in a separate apply.", saved.ConfigurationId, strings.Join(lines, "\n"))
		if configurationTypes[saved.TypeId].clusterOutposts {
			detail += " If you do both in one apply, a run can delete their data."
		}
		diagnostics.AddWarning("Another configuration already reads some of the same targets", detail)
	}
	return diagnostics
}

func explainConfigurationError(err error) string {
	switch {
	case client.IsNotFound(err):
		return err.Error() + "\n\nThe configuration, or a credential or an outpost that it uses, was deleted. Run terraform plan again."
	case client.HasCode(err, "outpost_not_accepted"):
		return err.Error() + "\n\nEach cluster in target_outpost_ids must also be in settings. If you're moving a cluster to another configuration, remove it from both places here."
	case client.HasCode(err, "outpost_target_mismatch"):
		return err.Error() + "\n\nEach key in target_outpost_ids must be the name of the cluster that the outpost runs in."
	}
	return err.Error()
}

func bindingChanges(before, after map[string]string) *[]api.ConfigurationBindingPut {
	changes := []api.ConfigurationBindingPut{}
	for _, slot := range slices.Sorted(maps.Keys(before)) {
		if _, kept := after[slot]; !kept {
			changes = append(changes, api.ConfigurationBindingPut{Slot: slot, CredentialId: nullable.NewNullNullable[string]()})
		}
	}
	for _, slot := range slices.Sorted(maps.Keys(after)) {
		if before[slot] != after[slot] {
			changes = append(changes, api.ConfigurationBindingPut{Slot: slot, CredentialId: nullable.NewNullableWithValue(after[slot])})
		}
	}
	return &changes
}

func slotsOf(bindings []api.BindingResponse) map[string]string {
	slots := map[string]string{}
	for _, binding := range bindings {
		slots[binding.Slot] = binding.CredentialId
	}
	return slots
}

func outpostsOf(configuration *api.ConfigurationResponse) map[string]string {
	if configuration.TargetOutpostIds == nil {
		return nil
	}
	return *configuration.TargetOutpostIds
}

// refreshedSlots leaves out the slots that aren't in the code.
func refreshedSlots(managed types.Map, current map[string]string) types.Map {
	if managed.IsNull() {
		return managed
	}
	slots := map[string]string{}
	for slot := range managed.Elements() {
		if id, bound := current[slot]; bound {
			slots[slot] = id
		}
	}
	return mapOf(slots)
}

func stringsOf(value types.Map) map[string]string {
	values := map[string]string{}
	for key, element := range value.Elements() {
		if text, ok := element.(types.String); ok {
			values[key] = text.ValueString()
		}
	}
	return values
}

func mapOf(values map[string]string) types.Map {
	elements := map[string]attr.Value{}
	for key, value := range values {
		elements[key] = types.StringValue(value)
	}
	return types.MapValueMust(types.StringType, elements)
}

func mapOrNull(values map[string]string) types.Map {
	if len(values) == 0 {
		return types.MapNull(types.StringType)
	}
	return mapOf(values)
}
