package provider

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"

	"github.com/subimagesec/terraform-provider-subimage/internal/client/api"
)

const (
	credentialList     = "/api/credentials"
	credentialTypeList = "/api/credentials/types"
)

// The states of a credential. Subimage reports a credential that it couldn't reach
// as active with a flag beside it, and the provider gives that its own name, so
// that nobody takes it for a working one.
const (
	credentialActive     = "active"
	credentialUnverified = "unverified"
	credentialVerifying  = "verifying"
	credentialRefused    = "needs_reinstall"
)

// credentialType returns what the API publishes about a type. Only the first call
// sends a request.
func (t *tenant) credentialType(ctx context.Context, id string) (api.CredentialTypeResponse, diag.Diagnostics) {
	var diagnostics diag.Diagnostics
	answer, err, _ := t.running.Do(credentialTypeList, func() (any, error) {
		if answer, known := t.lists.Load(credentialTypeList); known {
			return answer, nil
		}
		found, err := t.CredentialsListCredentialTypesWithResponse(ctx)
		if err != nil {
			return nil, err
		}
		if found.JSON200 == nil {
			return nil, errCredentialAnswer
		}
		t.lists.Store(credentialTypeList, found.JSON200.Items)
		return found.JSON200.Items, nil
	})
	if err != nil {
		diagnostics.AddError("Can't read the credential types", err.Error())
		return api.CredentialTypeResponse{}, diagnostics
	}
	credentialTypes := answer.([]api.CredentialTypeResponse)
	provider, _, _ := strings.Cut(id, ".")
	var related, all []string
	for _, credentialType := range credentialTypes {
		if credentialType.Id == id {
			return credentialType, diagnostics
		}
		all = append(all, credentialType.Id)
		if credentialType.Provider == provider {
			related = append(related, credentialType.Id)
		}
	}
	if len(related) == 0 {
		related = all
	}
	slices.Sort(related)
	diagnostics.AddAttributeError(path.Root("type"), "Unknown credential type",
		fmt.Sprintf("%s has no credential type %q. Use one of: %s. If the type is new, ask Subimage support to update your tenant.", t.Endpoint(), id, strings.Join(related, ", ")))
	return api.CredentialTypeResponse{}, diagnostics
}

func credentialStatus(credential *api.CredentialResponse) string {
	status, err := credential.Status.AsCredentialResponseStatus0()
	if err != nil {
		return ""
	}
	if status == credentialActive && credential.Unverified != nil && *credential.Unverified {
		return credentialUnverified
	}
	return string(status)
}

// credentialProblem says why a credential doesn't work, or returns nothing when it
// does.
func (t *tenant) credentialProblem(ctx context.Context, credential *api.CredentialResponse) string {
	reason, _ := credential.RejectionReason.Get()
	reason = t.providerText(ctx, credential, reason)
	switch status := credentialStatus(credential); status {
	case credentialActive:
		if credential.VerifiedAt.IsNull() || !credential.VerifiedAt.IsSpecified() {
			return "Subimage hasn't verified it yet."
		}
		if len(credential.Verified) == 0 {
			return "The provider accepted it, but it has none of the permissions that Subimage uses. The subimage_credential_setup data source has the instructions for its type."
		}
		return ""
	case credentialUnverified:
		return "Subimage couldn't reach the host. If only an outpost can reach it, Subimage can verify the credential after a configuration uses both the credential and the outpost."
	case credentialVerifying:
		return "Subimage is still verifying it."
	case credentialRefused:
		if reason == "" {
			reason = "The provider refused it."
		}
		return reason
	default:
		return strings.TrimSpace(fmt.Sprintf("It's %s. %s", status, reason))
	}
}

// providerText returns the text of a provider's error if the credential has no secret,
// as a role has none. Otherwise the text can quote a part of the secret, or an escaped
// form, so a search for the secret isn't enough. Terraform's messages often end up in
// the logs of a CI system.
func (t *tenant) providerText(ctx context.Context, credential *api.CredentialResponse, text string) string {
	if text == "" {
		return ""
	}
	credentialType, diagnostics := t.credentialType(ctx, credential.TypeId)
	if diagnostics.HasError() || credentialType.Primitive != api.CredentialTypeResponsePrimitiveFederated {
		return "Open the credential in Subimage to see the provider's answer. Terraform doesn't show it, because it can quote a secret."
	}
	return text
}

// How long a create or an update waits for a verification that runs in the
// background, and how often it looks. Tests shorten these.
var (
	credentialSettleLimit = time.Minute
	credentialSettlePoll  = 2 * time.Second
)

// settleCredential waits for a verification that runs in the background. It returns
// the newest answer that it has, even when the wait ends early.
func (t *tenant) settleCredential(ctx context.Context, credential *api.CredentialResponse, limit time.Duration) *api.CredentialResponse {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	for credentialStatus(credential) == credentialVerifying {
		if !credentialPause(ctx, credentialSettlePoll) {
			break
		}
		found, err := t.credential(ctx, credential.CredentialId)
		if err != nil {
			break
		}
		credential = found
	}
	return credential
}

// credentialPause waits, and returns false when the context ends first.
func credentialPause(ctx context.Context, wait time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(wait):
		return true
	}
}

// errCredentialAnswer is for an answer that reports success without the content that
// the API documents, as a proxy in between can send.
var errCredentialAnswer = errors.New("Subimage answered without the expected content. Check that nothing between Terraform and Subimage changes the answers, and try again.")

func (t *tenant) credential(ctx context.Context, id string) (*api.CredentialResponse, error) {
	found, err := t.CredentialsGetCredentialWithResponse(ctx, id)
	if err != nil {
		return nil, err
	}
	return checkCredentialAnswer(found.JSON200)
}

func checkCredentialAnswer(credential *api.CredentialResponse) (*api.CredentialResponse, error) {
	if credential == nil {
		return nil, errCredentialAnswer
	}
	return credential, nil
}
