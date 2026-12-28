package provider

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/oapi-codegen/nullable"

	"github.com/subimagesec/terraform-provider-subimage/internal/client"
	"github.com/subimagesec/terraform-provider-subimage/internal/client/api"
)

var (
	_ resource.ResourceWithConfigure      = (*credentialResource)(nil)
	_ resource.ResourceWithImportState    = (*credentialResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*credentialResource)(nil)
	_ resource.ResourceWithValidateConfig = (*credentialResource)(nil)
)

type credentialResource struct {
	tenant *tenant
}

func newCredentialResource() resource.Resource { return &credentialResource{} }

type credentialModel struct {
	ID              types.String  `tfsdk:"id"`
	Tenant          types.String  `tfsdk:"tenant"`
	Type            types.String  `tfsdk:"type"`
	Name            types.String  `tfsdk:"name"`
	Settings        types.Dynamic `tfsdk:"settings"`
	Computed        types.Dynamic `tfsdk:"computed"`
	SecretRef       types.Object  `tfsdk:"secret_ref"`
	SecretWO        types.String  `tfsdk:"secret_wo"`
	SecretFieldsWO  types.Map     `tfsdk:"secret_fields_wo"`
	SecretWOVersion types.Int64   `tfsdk:"secret_wo_version"`
	Status          types.String  `tfsdk:"status"`
	ChangeID        types.String  `tfsdk:"change_id"`
}

// credentialMemory is what the provider keeps in private state. It never holds a
// secret.
type credentialMemory struct {
	// Saved holds the settings as the server returned them. The server can rewrite a
	// value, so the user's own form can't tell whether somebody changed it.
	Saved credentialSettings `json:"saved"`
	// Imported is true until the first update after an import. The state then leaves out
	// the settings that have their default, also if the code has them.
	Imported bool `json:"imported,omitempty"`
}

// afterUpdate returns the memory after an update that sent these changes. Another
// setting keeps its old value here, because the state does too: if somebody changed it
// since the plan, the next read finds the difference.
func (m credentialMemory) afterUpdate(changes map[string]any, answer credentialSettings) credentialMemory {
	saved := maps.Clone(m.Saved)
	if saved == nil {
		saved = credentialSettings{}
	}
	for name := range changes {
		if value, exists := answer[name]; exists {
			saved[name] = value
		} else {
			delete(saved, name)
		}
	}
	return credentialMemory{Saved: saved}
}

const credentialMemoryKey = "credential"

type credentialPrivateState interface {
	GetKey(context.Context, string) ([]byte, diag.Diagnostics)
	SetKey(context.Context, string, []byte) diag.Diagnostics
}

func readCredentialMemory(ctx context.Context, private credentialPrivateState) (credentialMemory, diag.Diagnostics) {
	var memory credentialMemory
	raw, diagnostics := private.GetKey(ctx, credentialMemoryKey)
	if raw != nil {
		if err := json.Unmarshal(raw, &memory); err != nil {
			diagnostics.AddError("Can't read the private state of this credential", err.Error())
		}
	}
	return memory, diagnostics
}

func (m credentialMemory) write(ctx context.Context, private credentialPrivateState) diag.Diagnostics {
	raw, err := json.Marshal(m)
	if err != nil {
		return diag.Diagnostics{diag.NewErrorDiagnostic("Can't write the private state of this credential", err.Error())}
	}
	return private.SetKey(ctx, credentialMemoryKey, raw)
}

func (r *credentialResource) Metadata(_ context.Context, request resource.MetadataRequest, response *resource.MetadataResponse) {
	response.TypeName = request.ProviderTypeName + "_credential"
}

func (r *credentialResource) Schema(_ context.Context, _ resource.SchemaRequest, response *resource.SchemaResponse) {
	response.Schema = schema.Schema{
		MarkdownDescription: "Lets Subimage read one source, with a role in your cloud account, or with a secret.\n\n" +
			"The API client needs the admin role to apply, and the viewer role to plan.\n\n" +
			"A secret never reaches Terraform's state or a plan. Give it in one of three ways: `secret_ref` points to a secret in AWS Secrets Manager, `secret_wo` is a write-only string, and `secret_fields_wo` is a write-only map for a type whose secret has several fields. Write-only arguments need Terraform 1.11 or later. Pass the value in from an [ephemeral variable](https://developer.hashicorp.com/terraform/language/values/variables#exclude-values-from-state) or an ephemeral resource, because Terraform saves the value of an ordinary variable in a plan file.\n\n" +
			"Terraform saves a credential that doesn't work yet, and shows a warning. The warning has the reason, except for a type with a secret, because the text of a provider's error can quote it. This lets you create the credential first, and then a role that needs its external ID. To stop the apply until the credential works, add a `subimage_credential_verification`.\n\n" +
			"This resource can't create a type that you connect by approving an app at the provider, such as `github.app`. Connect it in Subimage, and read it with the `subimage_credential` data source.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "ID of the credential. Use it in a configuration's `credential_ids`, and to import the credential.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"tenant": tenantAttribute(),
			"type": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Type of the credential, such as `aws.scan_role` or `github.pat`. Another type replaces the credential.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"name": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Name that Subimage shows for the credential.",
			},
			"settings": schema.DynamicAttribute{
				Optional: true,
				MarkdownDescription: "Settings of the credential's type, as an object, such as `{ account_ids = [\"123456789012\"] }`. Settings are stored in the state, so never put a secret here.\n\n" +
					"Terraform manages only the settings that you write here, and ignores the others. A setting that you remove, or set to null, goes back to its default. After an import, the state holds every setting that differs from its default, so the first plan shows those that your code leaves out.",
			},
			"computed": schema.DynamicAttribute{
				Computed:            true,
				MarkdownDescription: "Values that Subimage sets itself, as an object. For `aws.secrets_role`, it has the `external_id` that the role's trust policy needs.",
			},
			"secret_ref": schema.SingleNestedAttribute{
				Optional: true,
				MarkdownDescription: "Secret that you keep in AWS Secrets Manager. Subimage reads it from there each time, so it never goes through Terraform.\n\n" +
					"Subimage reads it through your tenant's `aws.secrets_role` credential. That credential must exist and work first, and its `account_id` must be the AWS account that holds the secret.",
				Attributes: map[string]schema.Attribute{
					"arn": schema.StringAttribute{
						Required:            true,
						MarkdownDescription: "ARN of the secret.",
					},
					"via_credential_id": schema.StringAttribute{
						Optional:            true,
						MarkdownDescription: "ID of your tenant's `aws.secrets_role` credential. Subimage finds that credential without this, because a tenant has only one. Set it if the same code creates that credential, so that Terraform creates it first.",
					},
				},
			},
			"secret_wo": schema.StringAttribute{
				Optional:            true,
				Sensitive:           true,
				WriteOnly:           true,
				MarkdownDescription: "The secret, for a type whose secret is one value. Terraform sends it when it creates the credential, and when `secret_wo_version` changes.",
			},
			"secret_fields_wo": schema.MapAttribute{
				Optional:            true,
				Sensitive:           true,
				WriteOnly:           true,
				ElementType:         types.StringType,
				MarkdownDescription: "The secret, for a type whose secret has several fields, such as `api_key` and `app_key` for `datadog.app_key`. Terraform sends it when it creates the credential, and when `secret_wo_version` changes.",
			},
			"secret_wo_version": schema.Int64Attribute{
				Optional:            true,
				MarkdownDescription: "Version of `secret_wo` or `secret_fields_wo`. Terraform can't see that a write-only value changed, so raise this number to send a new secret. An imported credential keeps the secret that it has until you set this.",
			},
			"status": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "`active`, `unverified` when Subimage couldn't reach the host, `verifying`, `needs_reinstall` when the provider refused the credential, `suspended`, or `revoked`. Subimage shows the reason. It isn't stored here, because the text of a provider's error can hold part of a secret.",
			},
			"change_id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Changes each time Terraform sends new settings or a new secret. Pass it to `subimage_credential_verification`, so that it verifies the credential again.",
			},
		},
	}
}

func (r *credentialResource) Configure(_ context.Context, request resource.ConfigureRequest, _ *resource.ConfigureResponse) {
	// Terraform validates code before it configures the provider.
	r.tenant, _ = request.ProviderData.(*tenant)
}

var credentialSecretARN = regexp.MustCompile(`^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:\d{12}:secret:.+`)

func (r *credentialResource) ValidateConfig(ctx context.Context, request resource.ValidateConfigRequest, response *resource.ValidateConfigResponse) {
	var config credentialModel
	response.Diagnostics.Append(request.Config.Get(ctx, &config)...)
	if response.Diagnostics.HasError() {
		return
	}
	if name := config.Name; !name.IsNull() && !name.IsUnknown() && (name.ValueString() == "" || strings.TrimSpace(name.ValueString()) != name.ValueString()) {
		response.Diagnostics.AddAttributeError(path.Root("name"), "Invalid name", "The name can't be empty, and can't start or end with a space.")
	}
	if _, _, err := credentialSettingValues(config.Settings); err != nil {
		response.Diagnostics.AddAttributeError(path.Root("settings"), "Invalid settings", err.Error())
	}
	response.Diagnostics.Append(config.checkSecretForm(ctx)...)
}

// credentialGiven reports whether an argument has a value. One that Terraform doesn't
// know yet can still turn out to be null, so the apply checks it again.
func credentialGiven(value attr.Value) bool { return !value.IsNull() && !value.IsUnknown() }

// checkSecretForm finds the mistakes that don't depend on the type. Terraform
// prints the messages, so none of them holds a value.
func (m credentialModel) checkSecretForm(ctx context.Context) diag.Diagnostics {
	var diagnostics diag.Diagnostics
	sources := 0
	for _, value := range []attr.Value{m.SecretRef, m.SecretWO, m.SecretFieldsWO} {
		if credentialGiven(value) {
			sources++
		}
	}
	if sources > 1 {
		diagnostics.AddError("More than one secret", "Give only one of secret_ref, secret_wo, and secret_fields_wo. If the code has only one, ignore_changes keeps the old secret_ref. Remove secret_ref from ignore_changes.")
	}
	if credentialGiven(m.SecretRef) {
		if credentialGiven(m.SecretWOVersion) {
			diagnostics.AddAttributeError(path.Root("secret_wo_version"), "No write-only secret",
				"secret_wo_version is the version of secret_wo or secret_fields_wo. Remove it when you use secret_ref: Subimage reads the newest version of that secret itself.")
		}
		reference, problems := m.reference(ctx)
		diagnostics.Append(problems...)
		if !reference.ARN.IsUnknown() && !credentialSecretARN.MatchString(reference.ARN.ValueString()) {
			diagnostics.AddAttributeError(path.Root("secret_ref").AtName("arn"), "Not the ARN of a secret",
				"secret_ref takes the ARN of a secret in AWS Secrets Manager, such as arn:aws:secretsmanager:us-east-1:123456789012:secret:example-AbCdEf. It's stored in the state, so never put the secret itself here.")
		}
	}
	return diagnostics
}

type credentialReference struct {
	ARN             types.String `tfsdk:"arn"`
	ViaCredentialID types.String `tfsdk:"via_credential_id"`
}

var credentialReferenceTypes = map[string]attr.Type{"arn": types.StringType, "via_credential_id": types.StringType}

func (m credentialModel) reference(ctx context.Context) (credentialReference, diag.Diagnostics) {
	var reference credentialReference
	diagnostics := m.SecretRef.As(ctx, &reference, basetypes.ObjectAsOptions{})
	return reference, diagnostics
}

func credentialSecretFields(credentialType api.CredentialTypeResponse) []string {
	names := make([]string, len(credentialType.SecretForm))
	for i, field := range credentialType.SecretForm {
		names[i] = field.Name
	}
	return names
}

func credentialSecretAdvice(credentialType api.CredentialTypeResponse) string {
	if fields := credentialSecretFields(credentialType); len(fields) > 1 {
		return fmt.Sprintf("Give the secret in secret_fields_wo, with the fields %s, or in secret_ref.", strings.Join(fields, ", "))
	}
	return "Give the secret in secret_wo or secret_ref."
}

// checkSecret compares the secret with what the type takes. Pass the code, and not
// the plan, which never holds a write-only value.
func (m credentialModel) checkSecret(credentialType api.CredentialTypeResponse, needed bool) diag.Diagnostics {
	var diagnostics diag.Diagnostics
	fields := credentialSecretFields(credentialType)
	advice := credentialSecretAdvice(credentialType)
	switch {
	case len(fields) == 0:
		if credentialGiven(m.SecretRef) || credentialGiven(m.SecretWO) || credentialGiven(m.SecretFieldsWO) {
			diagnostics.AddError("This credential type has no secret",
				fmt.Sprintf("%s has no secret. Remove secret_ref, secret_wo, and secret_fields_wo.", credentialType.Id))
		}
	case m.SecretRef.IsNull() && m.SecretWO.IsNull() && m.SecretFieldsWO.IsNull():
		if needed {
			diagnostics.AddError("Missing secret", fmt.Sprintf("%s needs a secret. %s", credentialType.Id, advice))
		}
	case credentialGiven(m.SecretWO) && len(fields) > 1, credentialGiven(m.SecretFieldsWO) && len(fields) == 1:
		diagnostics.AddError("The secret has the wrong form", fmt.Sprintf("%s can't use this argument. %s", credentialType.Id, advice))
	case credentialGiven(m.SecretWO):
		if m.SecretWO.ValueString() == "" {
			diagnostics.AddAttributeError(path.Root("secret_wo"), "The secret is empty", "secret_wo has no text. Check the variable that it comes from.")
		}
	case credentialGiven(m.SecretFieldsWO):
		values := m.SecretFieldsWO.Elements()
		known := 0
		for _, field := range credentialType.SecretForm {
			value, exists := values[field.Name]
			if exists {
				known++
			}
			if field.Required && (!exists || value.IsNull() || value.Equal(types.StringValue(""))) {
				diagnostics.AddAttributeError(path.Root("secret_fields_wo"), "The secret is missing a field",
					fmt.Sprintf("%s needs a value for %s in secret_fields_wo.", credentialType.Id, field.Name))
			}
		}
		if known < len(values) {
			// The name stays out of the message: a key can be a secret in the wrong place.
			diagnostics.AddAttributeError(path.Root("secret_fields_wo"), "The secret has a field that doesn't exist",
				fmt.Sprintf("secret_fields_wo has a field that %s doesn't have. Its fields are: %s.", credentialType.Id, strings.Join(fields, ", ")))
		}
	}
	return diagnostics
}

// sendsSecret reports whether an update has a new secret to send. A new number says
// so for a write-only value, which the state never holds.
func (m credentialModel) sendsSecret(state credentialModel) bool {
	if !m.SecretRef.Equal(state.SecretRef) {
		return true
	}
	return !m.SecretWOVersion.IsNull() && !m.SecretWOVersion.Equal(state.SecretWOVersion)
}

func (r *credentialResource) ModifyPlan(ctx context.Context, request resource.ModifyPlanRequest, response *resource.ModifyPlanResponse) {
	if request.Plan.Raw.IsNull() {
		return
	}
	response.Diagnostics.Append(r.tenant.checkVersion(ctx, credentialList)...)
	var plan, config credentialModel
	response.Diagnostics.Append(request.Plan.Get(ctx, &plan)...)
	response.Diagnostics.Append(request.Config.Get(ctx, &config)...)
	if response.Diagnostics.HasError() || plan.Type.IsUnknown() {
		return
	}
	credentialType, diagnostics := r.tenant.credentialType(ctx, plan.Type.ValueString())
	response.Diagnostics.Append(diagnostics...)
	if response.Diagnostics.HasError() {
		return
	}
	var state credentialModel
	creates := request.State.Raw.IsNull()
	if !creates {
		response.Diagnostics.Append(request.State.Get(ctx, &state)...)
		creates = !plan.Type.Equal(state.Type)
	}
	if creates {
		response.Diagnostics.Append(checkCredentialCreate(credentialType)...)
	}
	form := newCredentialForm(credentialType)
	code, known, _ := parseCredentialSettings(plan.Settings)
	if known {
		for _, problem := range form.check(credentialType, code) {
			response.Diagnostics.AddAttributeError(path.Root("settings"), "Invalid settings", problem)
		}
	}
	if !creates {
		config.SecretRef = plan.SecretRef
		if plan.sendsSecret(state) {
			response.Diagnostics.Append(config.checkSecretForm(ctx)...)
		}
	}
	response.Diagnostics.Append(config.checkSecret(credentialType, creates || plan.sendsSecret(state))...)
	if response.Diagnostics.HasError() || creates {
		return
	}

	memory, diagnostics := readCredentialMemory(ctx, request.Private)
	response.Diagnostics.Append(diagnostics...)
	if response.Diagnostics.HasError() {
		return
	}
	before, _, _ := parseCredentialSettings(state.Settings)
	sameSettings := known && len(credentialChanges(code, before, memory.Saved)) == 0
	// An update that happens anyway also records the settings that have their default.
	onlySettings := plan.Name.Equal(state.Name) && plan.SecretRef.Equal(state.SecretRef) && plan.SecretWOVersion.Equal(state.SecretWOVersion)
	// Terraform accepts either the user's value or the one in the state. The one in
	// the state shows that nothing changes.
	if sameSettings && !form.adopts(code, before, memory.Imported && onlySettings) && !plan.Settings.IsNull() && !state.Settings.IsNull() {
		plan.Settings = state.Settings
	}
	// The framework planned new computed values, because it compared the code before
	// this function did.
	if sameSettings && !plan.sendsSecret(state) {
		plan.Computed, plan.Status, plan.ChangeID = state.Computed, state.Status, state.ChangeID
	} else {
		plan.Computed, plan.Status, plan.ChangeID = types.DynamicUnknown(), types.StringUnknown(), types.StringUnknown()
		if form.keepsComputed() {
			plan.Computed = state.Computed
		}
	}
	response.Diagnostics.Append(response.Plan.Set(ctx, &plan)...)
}

func checkCredentialCreate(credentialType api.CredentialTypeResponse) diag.Diagnostics {
	var diagnostics diag.Diagnostics
	switch {
	case credentialType.Acquisition == api.CredentialTypeResponseAcquisitionRedirect:
		diagnostics.AddAttributeError(path.Root("type"), "Terraform can't create this credential type",
			fmt.Sprintf("Somebody has to approve %s at the provider. Connect it in Subimage, and then read it with the subimage_credential data source.", credentialType.Id))
	case !credentialType.Available:
		diagnostics.AddAttributeError(path.Root("type"), "Your tenant can't use this credential type",
			fmt.Sprintf("%s isn't available in your tenant. Use another type, or ask Subimage support.", credentialType.Id))
	}
	return diagnostics
}

// prepare checks the values again, because the plan can have been made before
// Terraform knew all of them.
func (r *credentialResource) prepare(ctx context.Context, plan, config credentialModel, sendsSecret bool) (credentialForm, credentialSettings, diag.Diagnostics) {
	credentialType, diagnostics := r.tenant.credentialType(ctx, plan.Type.ValueString())
	if diagnostics.HasError() {
		return nil, nil, diagnostics
	}
	form := newCredentialForm(credentialType)
	settings, _, err := parseCredentialSettings(plan.Settings)
	if err != nil {
		diagnostics.AddAttributeError(path.Root("settings"), "Invalid settings", err.Error())
	}
	for _, problem := range form.check(credentialType, settings) {
		diagnostics.AddAttributeError(path.Root("settings"), "Invalid settings", problem)
	}
	if sendsSecret {
		diagnostics.Append(config.checkSecretForm(ctx)...)
	}
	diagnostics.Append(config.checkSecret(credentialType, sendsSecret)...)
	return form, settings, diagnostics
}

// secretToSend returns the one secret that the code gives, or nothing for a type
// without a secret.
func (m credentialModel) secretToSend(ctx context.Context) (one string, fields map[string]string, reference *api.AwsSecretsManagerRef, diagnostics diag.Diagnostics) {
	switch {
	case !m.SecretRef.IsNull():
		values, problems := m.reference(ctx)
		reference = &api.AwsSecretsManagerRef{Store: api.AwsSecretsManagerRefStoreAwsSecretsManager, Arn: values.ARN.ValueString()}
		if via := values.ViaCredentialID; !via.IsNull() {
			reference.ViaCredentialId = nullable.NewNullableWithValue(via.ValueString())
		}
		return "", nil, reference, problems
	case !m.SecretWO.IsNull():
		return m.SecretWO.ValueString(), nil, nil, nil
	}
	for name, value := range m.SecretFieldsWO.Elements() {
		if text, ok := value.(types.String); ok && !text.IsNull() {
			if fields == nil {
				fields = map[string]string{}
			}
			fields[name] = text.ValueString()
		}
	}
	return "", fields, nil, nil
}

func (r *credentialResource) Create(ctx context.Context, request resource.CreateRequest, response *resource.CreateResponse) {
	var plan, config credentialModel
	response.Diagnostics.Append(request.Plan.Get(ctx, &plan)...)
	response.Diagnostics.Append(request.Config.Get(ctx, &config)...)
	if response.Diagnostics.HasError() {
		return
	}
	form, settings, diagnostics := r.prepare(ctx, plan, config, true)
	response.Diagnostics.Append(diagnostics...)
	one, fields, reference, diagnostics := config.secretToSend(ctx)
	response.Diagnostics.Append(diagnostics...)
	if response.Diagnostics.HasError() {
		return
	}
	body := api.CredentialCreateRequest{TypeId: plan.Type.ValueString(), State: (*map[string]any)(&settings)}
	if !plan.Name.IsNull() {
		body.Name = nullable.NewNullableWithValue(plan.Name.ValueString())
	}
	var secret api.CredentialCreateRequest_Secret
	var err error
	switch {
	case reference != nil:
		body.SecretRef = nullable.NewNullableWithValue(*reference)
	case one != "":
		err = secret.FromCredentialCreateRequestSecret0(one)
		body.Secret = nullable.NewNullableWithValue(secret)
	case fields != nil:
		err = secret.FromCredentialCreateRequestSecret1(fields)
		body.Secret = nullable.NewNullableWithValue(secret)
	}
	if err != nil {
		response.Diagnostics.AddError("Can't send the secret", "Terraform couldn't write the secret as JSON.")
		return
	}
	answer, err := r.tenant.CredentialsCreateCredentialWithResponse(ctx,
		&api.CredentialsCreateCredentialParams{IdempotencyKey: client.NewIdempotencyKey()}, body)
	var created *api.CredentialResponse
	if err == nil {
		created, err = checkCredentialAnswer(answer.JSON201)
	}
	if err != nil {
		detail := config.hideSecret(err.Error())
		switch {
		case client.HasCode(err, "credential_exists"):
			detail += "\n\nIf Terraform should manage the one that exists, import it. If not, read it with the subimage_credential data source."
		case client.MayHaveApplied(err):
			detail += "\n\nSubimage can have created the credential anyway. Look for it in Subimage before you apply again, and import it if it's there."
		}
		response.Diagnostics.AddError("Can't create the credential", detail)
		return
	}
	plan.ID = types.StringValue(created.CredentialId)
	plan.Tenant = types.StringValue(r.tenant.Endpoint())
	plan.ChangeID = types.StringValue(rand.Text())
	// Save the ID before the wait, so that Terraform knows the credential even if the
	// apply stops here.
	memory := credentialMemory{Saved: form.snapshot(created.State)}
	response.Diagnostics.Append(plan.save(ctx, form, created, memory, &response.State, response.Private)...)
	if response.Diagnostics.HasError() {
		return
	}
	plan.Computed, plan.Status = types.DynamicUnknown(), types.StringUnknown()
	settled := r.tenant.settleCredential(ctx, created, credentialSettleLimit)
	response.Diagnostics.Append(plan.save(ctx, form, settled, memory, &response.State, response.Private)...)
	response.Diagnostics.Append(r.warning(ctx, settled)...)
}

type credentialStateWriter interface {
	Set(context.Context, any) diag.Diagnostics
}

// save records an answer from the API. A computed value that the plan already
// showed stays, because Terraform refuses another one. The next read updates it.
// The memory has to match the settings in the state, and not the newest answer: that
// one can hold a change that somebody made since, which the next plan has to show.
func (m *credentialModel) save(ctx context.Context, form credentialForm, saved *api.CredentialResponse, memory credentialMemory, state credentialStateWriter, private credentialPrivateState) diag.Diagnostics {
	if m.Computed.IsUnknown() {
		m.Computed = form.computed(saved.State)
	}
	if m.Status.IsUnknown() {
		m.Status = types.StringValue(credentialStatus(saved))
	}
	diagnostics := state.Set(ctx, m)
	diagnostics.Append(memory.write(ctx, private)...)
	return diagnostics
}

func credentialText(value nullable.Nullable[string]) types.String {
	text, err := value.Get()
	if err != nil {
		return types.StringNull()
	}
	return types.StringValue(text)
}

func (r *credentialResource) warning(ctx context.Context, credential *api.CredentialResponse) diag.Diagnostics {
	problem := r.tenant.credentialProblem(ctx, credential)
	if problem == "" {
		return nil
	}
	return diag.Diagnostics{diag.NewWarningDiagnostic("The credential doesn't work yet",
		fmt.Sprintf("Subimage saved %s, and can't use it yet: %s\n\nThis is expected if the same apply creates the role or the configuration that the credential needs. Add a subimage_credential_verification to check it after that.", credential.CredentialId, problem))}
}

// hideSecret takes the secret out of the message of a refused request.
func (m credentialModel) hideSecret(text string) string {
	secrets := []string{m.SecretWO.ValueString()}
	for _, value := range m.SecretFieldsWO.Elements() {
		if value, ok := value.(types.String); ok {
			secrets = append(secrets, value.ValueString())
		}
	}
	// One secret can be a part of another one.
	slices.SortFunc(secrets, func(a, b string) int { return len(b) - len(a) })
	for _, secret := range secrets {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, "(secret)")
		}
	}
	return text
}

func (r *credentialResource) Read(ctx context.Context, request resource.ReadRequest, response *resource.ReadResponse) {
	var state credentialModel
	response.Diagnostics.Append(request.State.Get(ctx, &state)...)
	response.Diagnostics.Append(r.tenant.checkState(state.Tenant)...)
	if response.Diagnostics.HasError() {
		return
	}
	response.Diagnostics.Append(r.tenant.checkVersion(ctx, credentialList)...)
	memory, diagnostics := readCredentialMemory(ctx, request.Private)
	response.Diagnostics.Append(diagnostics...)
	if response.Diagnostics.HasError() {
		return
	}
	current, err := r.tenant.credential(ctx, state.ID.ValueString())
	if client.IsNotFound(err) {
		response.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		response.Diagnostics.AddError("Can't read the credential", err.Error())
		return
	}
	credentialType, diagnostics := r.tenant.credentialType(ctx, current.TypeId)
	response.Diagnostics.Append(diagnostics...)
	if response.Diagnostics.HasError() {
		return
	}
	form := newCredentialForm(credentialType)
	// Only an import has no type yet.
	if state.Type.IsNull() {
		memory.Imported = true
		state.Settings = form.imported(current.State)
		state.ChangeID = types.StringValue(rand.Text())
	} else {
		state.Settings = form.refreshed(state.Settings, memory.Saved, current.State)
	}
	state.Type = types.StringValue(current.TypeId)
	state.Name = credentialText(current.Name)
	state.Tenant = types.StringValue(r.tenant.Endpoint())
	state.SecretRef = credentialReferenceOf(current)
	state.Computed, state.Status = types.DynamicUnknown(), types.StringUnknown()
	memory.Saved = form.snapshot(current.State)
	response.Diagnostics.Append(state.save(ctx, form, current, memory, &response.State, response.Private)...)
}

// credentialReferenceOf returns the reference that the user can write. The API also
// describes a secret that it stores itself, in a form that it doesn't take back.
func credentialReferenceOf(credential *api.CredentialResponse) types.Object {
	store, err := credential.SecretRef.Discriminator()
	if err != nil || store != string(api.AwsSecretsManagerRefStoreAwsSecretsManager) {
		return types.ObjectNull(credentialReferenceTypes)
	}
	reference, err := credential.SecretRef.AsAwsSecretsManagerRef()
	if err != nil {
		return types.ObjectNull(credentialReferenceTypes)
	}
	return types.ObjectValueMust(credentialReferenceTypes, map[string]attr.Value{
		"arn":               types.StringValue(reference.Arn),
		"via_credential_id": credentialText(reference.ViaCredentialId),
	})
}

func (r *credentialResource) Update(ctx context.Context, request resource.UpdateRequest, response *resource.UpdateResponse) {
	var plan, state, config credentialModel
	response.Diagnostics.Append(request.Plan.Get(ctx, &plan)...)
	response.Diagnostics.Append(request.State.Get(ctx, &state)...)
	response.Diagnostics.Append(request.Config.Get(ctx, &config)...)
	response.Diagnostics.Append(r.tenant.checkState(state.Tenant)...)
	memory, diagnostics := readCredentialMemory(ctx, request.Private)
	response.Diagnostics.Append(diagnostics...)
	if response.Diagnostics.HasError() {
		return
	}
	// With ignore_changes, the code can have another reference than the plan. The code is
	// needed only for the values that a plan never holds.
	config.SecretRef = plan.SecretRef
	sendsSecret := plan.sendsSecret(state)
	form, settings, diagnostics := r.prepare(ctx, plan, config, sendsSecret)
	response.Diagnostics.Append(diagnostics...)
	if response.Diagnostics.HasError() {
		return
	}

	var body api.CredentialPatchRequest
	before, _, _ := parseCredentialSettings(state.Settings)
	changes := credentialChanges(settings, before, memory.Saved)
	if len(changes) > 0 {
		body.State = &changes
	}
	renames := !plan.Name.Equal(state.Name)
	if renames {
		body.Name = nullable.NewNullNullable[string]()
		if !plan.Name.IsNull() {
			body.Name = nullable.NewNullableWithValue(plan.Name.ValueString())
		}
	}
	if sendsSecret {
		one, fields, reference, diagnostics := config.secretToSend(ctx)
		response.Diagnostics.Append(diagnostics...)
		var secret api.CredentialPatchRequest_Secret
		var err error
		switch {
		case reference != nil:
			body.SecretRef = nullable.NewNullableWithValue(*reference)
		case one != "":
			err = secret.FromCredentialPatchRequestSecret0(one)
			body.Secret = nullable.NewNullableWithValue(secret)
		default:
			err = secret.FromCredentialPatchRequestSecret1(fields)
			body.Secret = nullable.NewNullableWithValue(secret)
		}
		if err != nil {
			response.Diagnostics.AddError("Can't send the secret", "Terraform couldn't write the secret as JSON.")
		}
		if response.Diagnostics.HasError() {
			return
		}
	}

	// Each verification also counts as a change in the API, so the revision that the
	// plan saw can be old when nobody edited the credential. Read it again, and stop
	// only if somebody changed a value that this update writes.
	var saved *api.CredentialResponse
	for attempt := 1; saved == nil; attempt++ {
		current, err := r.tenant.credential(ctx, state.ID.ValueString())
		if client.IsNotFound(err) {
			response.Diagnostics.AddError("The credential was deleted after the plan",
				fmt.Sprintf("%s doesn't exist any more. Run terraform plan again to create a new one.", state.ID.ValueString()))
			return
		}
		if err != nil {
			response.Diagnostics.AddError("Can't read the credential before the update", err.Error())
			return
		}
		if len(changes) == 0 && !renames && !sendsSecret {
			saved = current
			break
		}
		if what := credentialChangedOutside(state, memory, current, changes, renames, sendsSecret); what != "" {
			response.Diagnostics.AddError("The credential changed after the plan",
				fmt.Sprintf("Somebody changed %s of %s in Subimage since Terraform read it, so nothing was changed. Run terraform plan again, and check the difference.", what, state.ID.ValueString()))
			return
		}
		// The API doesn't take a revision with a secret.
		if !sendsSecret {
			body.ExpectedRevision = nullable.NewNullableWithValue(current.Revision)
		}
		updated, err := r.tenant.CredentialsPatchCredentialWithResponse(ctx, state.ID.ValueString(), body)
		if err == nil {
			saved, err = checkCredentialAnswer(updated.JSON200)
		}
		switch {
		case client.HasCode(err, "credential_changed") && attempt < 5:
		case err != nil:
			detail := config.hideSecret(err.Error())
			if client.MayHaveApplied(err) {
				detail += "\n\nSubimage can have saved the change anyway. Run terraform plan again to see."
			}
			response.Diagnostics.AddError("Can't update the credential", detail)
			return
		}
	}
	memory = memory.afterUpdate(changes, form.snapshot(saved.State))
	if plan.ChangeID.IsUnknown() {
		plan.ChangeID = types.StringValue(rand.Text())
		saved = r.tenant.settleCredential(ctx, saved, credentialSettleLimit)
		response.Diagnostics.Append(r.warning(ctx, saved)...)
	}
	response.Diagnostics.Append(plan.save(ctx, form, saved, memory, &response.State, response.Private)...)
}

// credentialChangedOutside names the value that this update writes and that somebody changed
// since the plan. It returns nothing when there is none.
func credentialChangedOutside(state credentialModel, memory credentialMemory, current *api.CredentialResponse, changes map[string]any, renames, sendsSecret bool) string {
	for name := range changes {
		if !reflect.DeepEqual(memory.Saved[name], current.State[name]) {
			return "the setting " + name
		}
	}
	if renames && !state.Name.Equal(credentialText(current.Name)) {
		return "the name"
	}
	if sendsSecret && !state.SecretRef.Equal(credentialReferenceOf(current)) {
		return "the secret"
	}
	return ""
}

func (r *credentialResource) Delete(ctx context.Context, request resource.DeleteRequest, response *resource.DeleteResponse) {
	var state credentialModel
	response.Diagnostics.Append(request.State.Get(ctx, &state)...)
	response.Diagnostics.Append(r.tenant.checkState(state.Tenant)...)
	if response.Diagnostics.HasError() {
		return
	}
	_, err := r.tenant.CredentialsDeleteCredentialWithResponse(ctx, state.ID.ValueString())
	switch {
	case err == nil || client.IsNotFound(err):
	case client.HasCode(err, "credential_in_use"):
		response.Diagnostics.AddError("A configuration still uses the credential",
			err.Error()+"\n\nNothing was deleted. Remove the credential from the configuration's credential_ids, or delete the configuration, and apply again. "+
				"If Terraform manages the configuration, refer to this credential there by its id attribute, so that Terraform changes the configuration first. "+
				"To replace a credential that is in use, set create_before_destroy in its lifecycle block.")
	default:
		response.Diagnostics.AddError("Can't delete the credential", err.Error())
	}
}

func (r *credentialResource) ImportState(ctx context.Context, request resource.ImportStateRequest, response *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), request, response)
}
