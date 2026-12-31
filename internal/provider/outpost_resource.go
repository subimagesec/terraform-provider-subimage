package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/subimagesec/terraform-provider-subimage/internal/client"
	"github.com/subimagesec/terraform-provider-subimage/internal/client/api"
)

const outpostServer = "server"

// outpostTargets has the attribute that says which target it is, for each kind.
var outpostTargets = map[string]string{
	outpostServer:          "url",
	"self_managed_cluster": "name",
	"eks_cluster":          "arn",
	"gke_cluster":          "resource_name",
	"aks_cluster":          "resource_id",
}

var (
	_ resource.ResourceWithConfigure      = (*outpostResource)(nil)
	_ resource.ResourceWithImportState    = (*outpostResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*outpostResource)(nil)
	_ resource.ResourceWithValidateConfig = (*outpostResource)(nil)
)

type outpostResource struct {
	outpostTenant
}

type outpostModel struct {
	Tenant   types.String `tfsdk:"tenant"`
	ID       types.String `tfsdk:"id"`
	Hostname types.String `tfsdk:"hostname"`
	Target   types.Object `tfsdk:"target"`
}

func newOutpostResource() resource.Resource { return &outpostResource{} }

func (r *outpostResource) Metadata(_ context.Context, request resource.MetadataRequest, response *resource.MetadataResponse) {
	response.TypeName = request.ProviderTypeName + "_outpost"
}

func (r *outpostResource) Schema(_ context.Context, _ resource.SchemaRequest, response *resource.SchemaResponse) {
	response.Schema = schema.Schema{
		MarkdownDescription: "An outpost, which is the agent that lets Subimage reach a cluster or a server in a private network. This resource tells Subimage about the outpost. Install the agent itself with its Helm chart.\n\n" +
			"While a configuration uses an outpost, its target can't change and it can't be deleted. Replacing it takes two applies: first remove it from the configuration, and then replace it and add it back. Don't set `create_before_destroy`, because a cluster can have only one outpost.\n\n" +
			"Deleting an outpost keeps the workload identity that it signs in with, so an outpost that you replace keeps its client ID. If Terraform doesn't manage that identity, delete it yourself with `DELETE /api/outposts/identities/{identity_id}`. An older version of Subimage deletes the identity together with the outpost. Terraform then shows a warning, and you apply once more to create the identity again.\n\n" +
			"The API client needs the admin role to apply, and the viewer role to plan.",
		Attributes: map[string]schema.Attribute{
			"tenant": tenantAttribute(),
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "ID of the outpost.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"hostname": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Machine name that the outpost registers with, without the `.ts.net` domain. Use the `outpost_hostname` of a `subimage_outpost_identity`.",
				Validators:          []validator.String{outpostHostnameCheck},
			},
			"target": schema.SingleNestedAttribute{
				Required:            true,
				MarkdownDescription: "What the outpost reaches.",
				Attributes: map[string]schema.Attribute{
					"kind": schema.StringAttribute{
						Required:            true,
						MarkdownDescription: "One of `server`, `self_managed_cluster`, `eks_cluster`, `gke_cluster`, and `aks_cluster`.",
						Validators: []validator.String{outpostCheck{
							func(kind string) bool { return outpostTargets[kind] != "" },
							"must be server, self_managed_cluster, eks_cluster, gke_cluster, or aks_cluster",
						}},
					},
					"url": schema.StringAttribute{
						Optional:            true,
						Computed:            true,
						MarkdownDescription: "For a `server`: its address, such as `https://jamf.example.com`, without a path. If you leave it out, Subimage fills it in from the credential of the first configuration that uses the outpost.",
						Validators:          []validator.String{outpostServerCheck},
					},
					"name": schema.StringAttribute{
						Optional:            true,
						MarkdownDescription: "For a `self_managed_cluster`: the name that the cluster has in Subimage.",
						Validators: []validator.String{outpostPattern(regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`),
							"must have 1 to 253 letters, digits, dots, underscores, and hyphens, and must start with a letter or a digit")},
					},
					"arn": schema.StringAttribute{
						Optional:            true,
						MarkdownDescription: "For an `eks_cluster`: its ARN, such as `arn:aws:eks:us-east-1:123456789012:cluster/prod`.",
						Validators: []validator.String{outpostPattern(regexp.MustCompile(`^arn:aws[^:\s]*:eks:[^:\s]+:[0-9]{12}:cluster/[0-9A-Za-z][A-Za-z0-9_-]{0,99}$`),
							"must be the ARN of an EKS cluster, such as arn:aws:eks:us-east-1:123456789012:cluster/prod")},
					},
					"resource_name": schema.StringAttribute{
						Optional:            true,
						MarkdownDescription: "For a `gke_cluster`: its resource name, such as `projects/example/locations/us-central1/clusters/prod`. Use the project ID, not the project number.",
						Validators: []validator.String{outpostPattern(regexp.MustCompile(`^projects/[a-z][a-z0-9-]*[a-z0-9]/locations/[a-z0-9-]+/clusters/[a-z]([a-z0-9-]{0,38}[a-z0-9])?$`),
							"must be the resource name of a GKE cluster, such as projects/example/locations/us-central1/clusters/prod")},
					},
					"resource_id": schema.StringAttribute{
						Optional:            true,
						MarkdownDescription: "For an `aks_cluster`: its Azure resource ID, such as `/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/example/providers/Microsoft.ContainerService/managedClusters/prod`. With the `azurerm` provider, use the `id` of the `azurerm_kubernetes_cluster`.",
						// Azure ignores the letter case of a resource ID.
						Validators: []validator.String{outpostPattern(regexp.MustCompile(`(?i)^/subscriptions/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}/resourceGroups/[\p{L}\p{N}_.()-]{0,89}[\p{L}\p{N}_()-]/providers/Microsoft\.ContainerService/managedClusters/(?-i:[A-Za-z0-9]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?)$`),
							"must be the resource ID of an AKS cluster, such as /subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/example/providers/Microsoft.ContainerService/managedClusters/prod")},
					},
				},
			},
		},
	}
}

var (
	hostnamePattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$`)
	tailnetDomain   = regexp.MustCompile(`(?i)\.tail[a-z0-9]+\.ts\.net$`)
)

var outpostHostnameCheck = outpostCheck{
	func(hostname string) bool {
		return hostnamePattern.MatchString(hostname) && !tailnetDomain.MatchString(hostname)
	},
	"must be a machine name, such as example-prod-outpost, without the .ts.net domain",
}

var outpostServerCheck = outpostCheck{
	func(address string) bool {
		server, err := url.Parse(address)
		return err == nil && server.Scheme != "" && server.Host != "" && address == server.Scheme+"://"+server.Host
	},
	"must have only a scheme, a host, and an optional port, such as https://jamf.example.com",
}

func (r *outpostResource) ValidateConfig(ctx context.Context, request resource.ValidateConfigRequest, response *resource.ValidateConfigResponse) {
	target := path.Root("target")
	var object types.Object
	response.Diagnostics.Append(request.Config.GetAttribute(ctx, target, &object)...)
	if response.Diagnostics.HasError() || object.IsNull() || object.IsUnknown() {
		return
	}
	kind := targetValue(object, "kind")
	if kind.IsUnknown() || outpostTargets[kind.ValueString()] == "" {
		return
	}
	for owner, name := range outpostTargets {
		value := targetValue(object, name)
		switch {
		// Terraform checks again when it knows the value.
		case value.IsUnknown():
		case owner != kind.ValueString() && !value.IsNull():
			response.Diagnostics.AddAttributeError(target.AtName(name), "Wrong attribute for the target",
				fmt.Sprintf("%s is only for a target of the kind %s. Remove it, or change kind.", name, owner))
		case owner == kind.ValueString() && owner != outpostServer && value.IsNull():
			response.Diagnostics.AddAttributeError(target, "Incomplete target",
				fmt.Sprintf("A target of the kind %s needs %s.", owner, name))
		}
	}
}

func (r *outpostResource) ModifyPlan(ctx context.Context, request resource.ModifyPlanRequest, response *resource.ModifyPlanResponse) {
	response.Diagnostics.Append(r.tenant.checkVersion(ctx, outpostList)...)
	if response.Diagnostics.HasError() || request.Plan.Raw.IsNull() {
		return
	}
	var config, plan, state outpostModel
	response.Diagnostics.Append(request.Config.Get(ctx, &config)...)
	response.Diagnostics.Append(request.Plan.Get(ctx, &plan)...)
	if !request.State.Raw.IsNull() {
		response.Diagnostics.Append(request.State.Get(ctx, &state)...)
	}
	if response.Diagnostics.HasError() || config.Target.IsUnknown() || !targetValue(config.Target, "url").IsNull() {
		return
	}
	// The framework marks the address as unknown whenever anything else changes.
	address := path.Root("target").AtName("url")
	switch kind := targetValue(plan.Target, "kind"); {
	case kind.IsUnknown() || !targetValue(plan.Target, "url").IsUnknown():
	case kind.ValueString() != outpostServer:
		response.Diagnostics.Append(response.Plan.SetAttribute(ctx, address, types.StringNull())...)
	case !targetValue(state.Target, "url").IsNull():
		response.Diagnostics.Append(response.Plan.SetAttribute(ctx, address, targetValue(state.Target, "url"))...)
	}
}

func (r *outpostResource) Create(ctx context.Context, request resource.CreateRequest, response *resource.CreateResponse) {
	var model outpostModel
	response.Diagnostics.Append(request.Plan.Get(ctx, &model)...)
	if response.Diagnostics.HasError() {
		return
	}
	body := api.OutpostCreateRequest{Hostname: model.Hostname.ValueString(), Target: &api.OutpostCreateRequest_Target{}}
	if err := body.Target.UnmarshalJSON(encodeTarget(model.Target)); err != nil {
		response.Diagnostics.AddError("Can't create the outpost", err.Error())
		return
	}
	created, err := r.tenant.ConfigurationsCreateOutpostWithResponse(ctx,
		&api.ConfigurationsCreateOutpostParams{IdempotencyKey: client.NewIdempotencyKey()}, body)
	if err == nil && created.JSON201 == nil {
		err = errOutpostAnswer
	}
	if err != nil {
		addOutpostCreateError(&response.Diagnostics, "Can't create the outpost", err, outpostAdvice,
			"Look for its hostname in GET "+outpostList+", which also has the ID to import it by.")
		return
	}
	response.Diagnostics.Append(response.State.SetAttribute(ctx, path.Root("id"), created.JSON201.OutpostId)...)
	response.Diagnostics.Append(r.fill(ctx, &model, *created.JSON201)...)
	response.Diagnostics.Append(response.State.Set(ctx, model)...)
}

func (r *outpostResource) Read(ctx context.Context, request resource.ReadRequest, response *resource.ReadResponse) {
	var model outpostModel
	response.Diagnostics.Append(request.State.Get(ctx, &model)...)
	response.Diagnostics.Append(r.tenant.checkState(model.Tenant)...)
	if response.Diagnostics.HasError() {
		return
	}
	response.Diagnostics.Append(r.tenant.checkVersion(ctx, outpostList)...)
	if response.Diagnostics.HasError() {
		return
	}
	found, err := r.tenant.ConfigurationsGetOutpostWithResponse(ctx, model.ID.ValueString())
	if err == nil && found.JSON200 == nil {
		err = errOutpostAnswer
	}
	if client.IsNotFound(err) {
		response.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		response.Diagnostics.AddError("Can't read the outpost", err.Error())
		return
	}
	response.Diagnostics.Append(r.fill(ctx, &model, *found.JSON200)...)
	if response.Diagnostics.HasError() {
		return
	}
	response.Diagnostics.Append(response.State.Set(ctx, model)...)
}

func (r *outpostResource) Update(ctx context.Context, request resource.UpdateRequest, response *resource.UpdateResponse) {
	var plan, state outpostModel
	response.Diagnostics.Append(request.Plan.Get(ctx, &plan)...)
	response.Diagnostics.Append(request.State.Get(ctx, &state)...)
	response.Diagnostics.Append(r.tenant.checkState(state.Tenant)...)
	if response.Diagnostics.HasError() {
		return
	}
	body := api.OutpostRequest{Hostname: plan.Hostname.ValueString()}
	// Somebody, or Subimage itself, can have changed the target since the plan. Sending
	// a target that this plan doesn't change would undo that. An unknown address of a
	// server that stays a server isn't a change.
	unknownAddress := targetValue(plan.Target, "url").IsUnknown()
	sendTarget := !plan.Target.Equal(state.Target) && !(unknownAddress && targetValue(state.Target, "kind").ValueString() == outpostServer)
	if sendTarget {
		var target api.OutpostRequest_Target
		if err := target.UnmarshalJSON(encodeTarget(plan.Target)); err != nil {
			response.Diagnostics.AddError("Can't change the outpost", err.Error())
			return
		}
		body.Target.Set(target)
	}
	updated, err := r.tenant.ConfigurationsUpdateOutpostWithResponse(ctx, state.ID.ValueString(), body)
	if err == nil && updated.JSON200 == nil {
		err = errOutpostAnswer
	}
	if err != nil {
		addOutpostError(&response.Diagnostics, "Can't change the outpost", err, outpostAdvice)
		return
	}
	planned := plan.Target
	response.Diagnostics.Append(r.fill(ctx, &plan, *updated.JSON200)...)
	if !sendTarget && !unknownAddress {
		// Terraform accepts only the target that it planned. The next plan shows the
		// change that somebody else made.
		plan.Target = planned
	}
	response.Diagnostics.Append(response.State.Set(ctx, plan)...)
}

func (r *outpostResource) Delete(ctx context.Context, request resource.DeleteRequest, response *resource.DeleteResponse) {
	var model outpostModel
	response.Diagnostics.Append(request.State.Get(ctx, &model)...)
	response.Diagnostics.Append(r.tenant.checkState(model.Tenant)...)
	if response.Diagnostics.HasError() {
		return
	}
	hostname := model.Hostname.ValueString()
	identity, lookupErr := r.identityOf(ctx, hostname)
	keep := true
	_, err := r.tenant.ConfigurationsDeleteOutpostWithResponse(ctx, model.ID.ValueString(), &api.ConfigurationsDeleteOutpostParams{KeepIdentity: &keep})
	// An outpost that is already gone can be one that an earlier try deleted, so its
	// identity still needs the check.
	if err != nil && !client.IsNotFound(err) {
		addOutpostError(&response.Diagnostics, "Can't delete the outpost", err, outpostAdvice)
		return
	}
	if lookupErr == nil && identity == nil {
		return
	}
	// An older version of Subimage ignores keep_identity, and doesn't say so.
	kept, err := r.identityOf(ctx, hostname)
	switch {
	case err == nil && kept != nil && (identity == nil || kept.Id == identity.Id):
	case err == nil && identity != nil:
		response.Diagnostics.AddWarning("The outpost's identity is gone too",
			fmt.Sprintf("The outpost signed in with the workload identity %s. An older version of Subimage deletes the two together, and a newer one keeps the identity. If you're also deleting the identity, there's nothing to do. If you're replacing the outpost, apply once more now. Terraform then creates the identity again and gives Helm its new client ID. Until then, the outpost can't sign in again after a restart.", identity.Name))
	default:
		if err == nil {
			err = lookupErr
		}
		response.Diagnostics.AddWarning("Can't tell whether the outpost's identity still exists",
			err.Error()+"\n\nTerraform deleted the outpost. An older version of Subimage also deletes the workload identity that the outpost signed in with. If Terraform manages that identity, plan again. If the plan creates the identity, apply it, because the outpost can't sign in again after a restart without it.")
	}
}

func (r *outpostResource) ImportState(ctx context.Context, request resource.ImportStateRequest, response *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), request, response)
}

var outpostAdvice = map[string]string{
	"not_found":            "Somebody deleted the outpost after Terraform made this plan. Plan again.",
	"outpost_in_use":       "While a configuration uses an outpost, its target can't change and it can't be deleted, so this takes two applies. First, remove the outpost from the configuration, and apply. Then change, replace, or delete the outpost, and apply again. If you keep the outpost, add it back to the configuration.",
	"outpost_has_identity": "The outpost signs in with a workload identity that has the same name, so the two change together. If Terraform manages the identity, change its name there, set hostname to its outpost_hostname, and remove create_before_destroy from it. If it doesn't, keep the old hostname, or replace the outpost. If a configuration uses the outpost, replacing it takes two applies: remove it from the configuration first.",
	"outpost_target_taken": "A cluster can have only one outpost. Import the outpost that it has, or delete that one first. If Terraform is replacing this outpost, remove create_before_destroy. If a configuration uses the outpost, replacing it takes two applies: remove it from the configuration first.",
	"outpost_exists":       "Import the outpost that has this hostname, or choose another hostname. GET " + outpostList + " lists the ID of each outpost. If Terraform is replacing this outpost, remove create_before_destroy.",
}

// identityOf returns the identity that an outpost signs in with, or nil if it has none.
func (r *outpostResource) identityOf(ctx context.Context, hostname string) (*api.OutpostIdentity, error) {
	tenantID, err := r.outpostTenantID(ctx)
	if err != nil {
		return nil, err
	}
	identities, err := r.tenant.OutpostsListOutpostIdentitiesWithResponse(ctx)
	if err == nil && identities.JSON200 == nil {
		err = errOutpostAnswer
	}
	if err != nil {
		return nil, err
	}
	for _, identity := range identities.JSON200.Items {
		if outpostHostname(tenantID, identity.Name) == hostname {
			return &identity, nil
		}
	}
	return nil, nil
}

func (r *outpostResource) fill(ctx context.Context, model *outpostModel, outpost api.OutpostResponse) diag.Diagnostics {
	model.Tenant = types.StringValue(r.tenant.Endpoint())
	model.ID = types.StringValue(outpost.OutpostId)
	model.Hostname = types.StringValue(outpost.Hostname)
	target, diagnostics := decodeTarget(outpost)
	if !diagnostics.HasError() {
		model.Target = target
	}
	return diagnostics
}

// targetValue reads one attribute of a target. It's null if there is no target.
func targetValue(target types.Object, name string) types.String {
	value, _ := target.Attributes()[name].(types.String)
	return value
}

// encodeTarget writes a target as the API reads it. Each of the API's requests has
// its own type for the same JSON.
func encodeTarget(target types.Object) []byte {
	kind := targetValue(target, "kind").ValueString()
	fields := map[string]string{"kind": kind}
	if value := targetValue(target, outpostTargets[kind]); value.ValueString() != "" {
		fields[outpostTargets[kind]] = value.ValueString()
	}
	encoded, _ := json.Marshal(fields)
	return encoded
}

func decodeTarget(outpost api.OutpostResponse) (types.Object, diag.Diagnostics) {
	attributeTypes := map[string]attr.Type{"kind": types.StringType}
	for _, name := range outpostTargets {
		attributeTypes[name] = types.StringType
	}
	// An outpost from before Subimage recorded targets has none.
	target, err := outpost.Target.Get()
	if err != nil {
		return types.ObjectNull(attributeTypes), nil
	}
	var diagnostics diag.Diagnostics
	var fields map[string]any
	encoded, err := target.MarshalJSON()
	if err == nil {
		err = json.Unmarshal(encoded, &fields)
	}
	kind, _ := fields["kind"].(string)
	if err != nil || outpostTargets[kind] == "" {
		diagnostics.AddError("Can't read the outpost's target",
			"This version of the provider doesn't know the kind of target that the outpost has. Use a newer version.")
		return types.ObjectNull(attributeTypes), diagnostics
	}
	values := map[string]attr.Value{}
	for name := range attributeTypes {
		values[name] = types.StringNull()
		if value, ok := fields[name].(string); ok {
			values[name] = types.StringValue(value)
		}
	}
	return types.ObjectValue(attributeTypes, values)
}
