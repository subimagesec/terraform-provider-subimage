package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/subimagesec/terraform-provider-subimage/internal/client"
	"github.com/subimagesec/terraform-provider-subimage/internal/client/api"
)

// The waits between two verifications double from the first to the last. Tests
// shorten these.
var (
	credentialVerifyFirstWait = 5 * time.Second
	credentialVerifyLastWait  = 30 * time.Second
)

var (
	_ resource.ResourceWithConfigure      = (*credentialVerificationResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*credentialVerificationResource)(nil)
	_ resource.ResourceWithValidateConfig = (*credentialVerificationResource)(nil)
)

type credentialVerificationResource struct {
	tenant *tenant
}

func newCredentialVerificationResource() resource.Resource { return &credentialVerificationResource{} }

type credentialVerificationModel struct {
	Tenant       types.String `tfsdk:"tenant"`
	CredentialID types.String `tfsdk:"credential_id"`
	ChangeID     types.String `tfsdk:"change_id"`
	Timeout      types.String `tfsdk:"timeout"`
}

func (r *credentialVerificationResource) Metadata(_ context.Context, request resource.MetadataRequest, response *resource.MetadataResponse) {
	response.TypeName = request.ProviderTypeName + "_credential_verification"
}

func (r *credentialVerificationResource) Schema(_ context.Context, _ resource.SchemaRequest, response *resource.SchemaResponse) {
	response.Schema = schema.Schema{
		MarkdownDescription: "Waits until a credential works, and stops the apply with the reason if it doesn't.\n\n" +
			"The API client needs the admin role to apply, and the viewer role to plan.\n\n" +
			"A new cloud role can take a minute to work, so Subimage verifies the credential again and again until `timeout`. Use `depends_on` to run this after the role exists, and refer to this resource from whatever needs a working credential.\n\n" +
			"If only an outpost can reach the credential's host, Subimage can't verify the credential until a configuration uses both of them. Until then, its status is `unverified`, which doesn't count as working. Put the configuration in `depends_on`, so that the verification comes after it.\n\n" +
			"If the credential stops working later, the next plan creates this resource again, and the apply fails with the reason. To delete this resource changes nothing in Subimage.",
		Attributes: map[string]schema.Attribute{
			"tenant": tenantAttribute(),
			"credential_id": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "ID of the credential to verify.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"change_id": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "The `change_id` of the `subimage_credential`. It changes with the credential's settings and secret, and Subimage then verifies the credential again. For a credential that isn't in your code, use any text, and change it to verify again.",
			},
			"timeout": schema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString("5m"),
				MarkdownDescription: "How long to wait for the credential to work, such as `90s` or `10m`. Defaults to `5m`.",
			},
		},
	}
}

func (r *credentialVerificationResource) Configure(_ context.Context, request resource.ConfigureRequest, _ *resource.ConfigureResponse) {
	// Terraform validates code before it configures the provider.
	r.tenant, _ = request.ProviderData.(*tenant)
}

func (r *credentialVerificationResource) ValidateConfig(ctx context.Context, request resource.ValidateConfigRequest, response *resource.ValidateConfigResponse) {
	var timeout types.String
	response.Diagnostics.Append(request.Config.GetAttribute(ctx, path.Root("timeout"), &timeout)...)
	if timeout.IsNull() || timeout.IsUnknown() {
		return
	}
	if _, problems := parseVerificationTimeout(timeout); problems.HasError() {
		response.Diagnostics.Append(problems...)
	}
}

func parseVerificationTimeout(value types.String) (time.Duration, diag.Diagnostics) {
	var diagnostics diag.Diagnostics
	timeout, err := time.ParseDuration(value.ValueString())
	if err != nil || timeout <= 0 {
		diagnostics.AddAttributeError(path.Root("timeout"), "Invalid timeout", "The timeout must be a number with a unit, such as 90s or 10m.")
	}
	return timeout, diagnostics
}

func (r *credentialVerificationResource) ModifyPlan(ctx context.Context, request resource.ModifyPlanRequest, response *resource.ModifyPlanResponse) {
	if !request.Plan.Raw.IsNull() {
		response.Diagnostics.Append(r.tenant.checkVersion(ctx, credentialList)...)
	}
}

func (r *credentialVerificationResource) Create(ctx context.Context, request resource.CreateRequest, response *resource.CreateResponse) {
	var plan credentialVerificationModel
	response.Diagnostics.Append(request.Plan.Get(ctx, &plan)...)
	if response.Diagnostics.HasError() {
		return
	}
	response.Diagnostics.Append(r.verify(ctx, plan)...)
	if response.Diagnostics.HasError() {
		return
	}
	plan.Tenant = types.StringValue(r.tenant.Endpoint())
	response.Diagnostics.Append(response.State.Set(ctx, &plan)...)
}

func (r *credentialVerificationResource) Update(ctx context.Context, request resource.UpdateRequest, response *resource.UpdateResponse) {
	var plan, state credentialVerificationModel
	response.Diagnostics.Append(request.Plan.Get(ctx, &plan)...)
	response.Diagnostics.Append(request.State.Get(ctx, &state)...)
	response.Diagnostics.Append(r.tenant.checkState(state.Tenant)...)
	if response.Diagnostics.HasError() {
		return
	}
	if !plan.ChangeID.Equal(state.ChangeID) {
		response.Diagnostics.Append(r.verify(ctx, plan)...)
		// The state keeps the old change ID after a failure, so the next apply verifies
		// the credential again.
		if response.Diagnostics.HasError() {
			return
		}
	}
	response.Diagnostics.Append(response.State.Set(ctx, &plan)...)
}

func (r *credentialVerificationResource) Read(ctx context.Context, request resource.ReadRequest, response *resource.ReadResponse) {
	var state credentialVerificationModel
	response.Diagnostics.Append(request.State.Get(ctx, &state)...)
	response.Diagnostics.Append(r.tenant.checkState(state.Tenant)...)
	if response.Diagnostics.HasError() {
		return
	}
	response.Diagnostics.Append(r.tenant.checkVersion(ctx, credentialList)...)
	if response.Diagnostics.HasError() {
		return
	}
	found, err := r.tenant.credential(ctx, state.CredentialID.ValueString())
	if client.IsNotFound(err) {
		response.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		response.Diagnostics.AddError("Can't read the credential", err.Error())
		return
	}
	// While Subimage verifies a credential, the last result still counts.
	if credentialStatus(found) != credentialVerifying && r.tenant.credentialProblem(ctx, found) != "" {
		response.State.RemoveResource(ctx)
	}
}

func (r *credentialVerificationResource) Delete(ctx context.Context, request resource.DeleteRequest, response *resource.DeleteResponse) {
	var state credentialVerificationModel
	response.Diagnostics.Append(request.State.Get(ctx, &state)...)
	response.Diagnostics.Append(r.tenant.checkState(state.Tenant)...)
}

// verify asks Subimage to verify the credential until it works or the time is up.
func (r *credentialVerificationResource) verify(ctx context.Context, plan credentialVerificationModel) diag.Diagnostics {
	timeout, diagnostics := parseVerificationTimeout(plan.Timeout)
	if diagnostics.HasError() {
		return diagnostics
	}
	id := plan.CredentialID.ValueString()
	limited, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	const noAnswer = "Subimage didn't answer in time."
	problem := noAnswer
	// If Subimage can't reach the host, it answers with the last result of a credential
	// that didn't change. Only a newer result than this one counts.
	var before *api.CredentialResponse
	for wait := credentialVerifyFirstWait; ; wait = min(2*wait, credentialVerifyLastWait) {
		var credential *api.CredentialResponse
		var err error
		if before == nil {
			before, err = r.tenant.credential(limited, id)
		}
		if err == nil {
			credential, err = r.verifyOnce(limited, id, timeout)
		}
		switch {
		case limited.Err() != nil && err != nil:
			// The time ran out during a request, so the last answer is the better reason.
		case err != nil && !isTemporaryVerificationError(err):
			diagnostics.AddError("Can't verify the credential", explainVerificationError(err, id))
			return diagnostics
		case err != nil:
			problem = err.Error()
		case credentialStatus(credential) == credentialVerifying && problem != noAnswer:
			// This try didn't end, so the last answer is the better reason here too.
		case credentialStatus(credential) == credentialActive && !credentialVerifiedAt(credential).After(credentialVerifiedAt(before)):
			problem = "Subimage couldn't reach the host this time, and only has an older result. Check that the host is up."
		default:
			problem = r.tenant.credentialProblem(limited, credential)
			if problem == "" {
				if note, _ := credential.State[credentialNote].(string); note != "" {
					diagnostics.AddWarning("The credential works, but not everywhere", fmt.Sprintf("Subimage verified %s, and noted: %s", id, r.tenant.providerText(limited, credential, note)))
				}
				return diagnostics
			}
			if status := credentialStatus(credential); status != credentialActive && status != credentialUnverified && status != credentialVerifying && status != credentialRefused {
				diagnostics.AddError("The credential doesn't work", fmt.Sprintf("%s can't be verified. %s", id, problem))
				return diagnostics
			}
		}
		if credentialPause(limited, wait) {
			continue
		}
		if ctx.Err() != nil {
			diagnostics.AddError("Stopped before the credential worked", fmt.Sprintf("Apply again to verify %s. The last answer was: %s", id, problem))
			return diagnostics
		}
		diagnostics.AddError("The credential doesn't work",
			fmt.Sprintf("Subimage couldn't verify %s within %s. The last answer was: %s\n\nFix the cause, and apply again. If it only needs more time, raise the timeout.", id, plan.Timeout.ValueString(), problem))
		return diagnostics
	}
}

// credentialVerifiedAt returns when a verification last succeeded, or the zero time.
func credentialVerifiedAt(credential *api.CredentialResponse) time.Time {
	at, _ := credential.VerifiedAt.Get()
	return at
}

func (r *credentialVerificationResource) verifyOnce(ctx context.Context, id string, limit time.Duration) (*api.CredentialResponse, error) {
	answer, err := r.tenant.CredentialsVerifyCredentialWithResponse(ctx, id)
	if err != nil {
		return nil, err
	}
	verified, err := checkCredentialAnswer(answer.JSON200)
	if err != nil {
		return nil, err
	}
	return r.tenant.settleCredential(ctx, verified, limit), nil
}

// isTemporaryVerificationError reports whether the same request can succeed later. The client
// doesn't send a verification again by itself.
func isTemporaryVerificationError(err error) bool {
	var signIn *client.SignInError
	if errors.As(err, &signIn) {
		return signIn.Temporary()
	}
	var refusal *client.Error
	if !errors.As(err, &refusal) {
		return true
	}
	return refusal.StatusCode == http.StatusTooManyRequests || refusal.StatusCode >= http.StatusInternalServerError
}

func explainVerificationError(err error, id string) string {
	switch {
	case client.IsNotFound(err):
		return fmt.Sprintf("%s doesn't exist in Subimage. Run terraform plan again.", id)
	case client.HasCode(err, "credential_not_verifiable"):
		return err.Error() + "\n\nConnect the credential again in Subimage, or replace it."
	}
	return err.Error()
}
