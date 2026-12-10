package resourcequota

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/rancher/webhook/pkg/admission"
	"github.com/stretchr/testify/assert"
	admissionv1 "k8s.io/api/admission/v1"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

const (
	testNamespace = "test-ns"
)

func TestResourceQuotaValidator(t *testing.T) {
	t.Parallel()

	rqOld := makeObject("rq", testNamespace, nil, corev1.ResourceList{
		corev1.ResourceLimitsCPU: resource.MustParse("1"),
	})
	rq := makeObject("rq", testNamespace, nil, corev1.ResourceList{
		corev1.ResourceLimitsCPU:    resource.MustParse("100"),
		corev1.ResourceLimitsMemory: resource.MustParse("100Gi"),
	})
	rqManaged := makeObject("rqmanaged", testNamespace, markerLabels(), corev1.ResourceList{
		corev1.ResourceLimitsCPU:    resource.MustParse("1"),
		corev1.ResourceLimitsMemory: resource.MustParse("1Gi"),
	})
	rqManagedNew := makeObject("rqmanaged", testNamespace, markerLabels(), corev1.ResourceList{
		corev1.ResourceLimitsCPU:    resource.MustParse("2"),
		corev1.ResourceLimitsMemory: resource.MustParse("1Gi"),
	})

	tests := []struct {
		name        string
		operation   admissionv1.Operation
		subresource string
		oldRQ       *corev1.ResourceQuota
		newRQ       *corev1.ResourceQuota
		wantAllowed bool
		wantErr     bool
		system      string
	}{
		// --- CREATE ---
		{
			name:        "create unmanaged is allowed",
			operation:   admissionv1.Create,
			newRQ:       rq,
			wantAllowed: true,
		},
		{
			name:        "create managed is denied",
			operation:   admissionv1.Create,
			newRQ:       rqManaged,
			wantAllowed: false,
		},
		// --- UPDATE ---
		{
			name:        "update unmanaged is allowed",
			operation:   admissionv1.Update,
			oldRQ:       rqOld,
			newRQ:       rq,
			wantAllowed: true,
		},
		{
			name:        "update managed by harvester controller is allowed",
			operation:   admissionv1.Update,
			oldRQ:       rqManaged,
			newRQ:       rqManagedNew,
			wantAllowed: true,
			system:      harvesterController,
		},
		{
			name:        "update managed by api server is denied",
			operation:   admissionv1.Update,
			oldRQ:       rqManaged,
			newRQ:       rqManagedNew,
			wantAllowed: false,
			system:      kubernetesAPIServer,
		},
		{
			name:        "update managed by namespace controller is denied",
			operation:   admissionv1.Update,
			oldRQ:       rqManaged,
			newRQ:       rqManagedNew,
			wantAllowed: false,
			system:      kubernetesNamespaceController,
		},
		{
			name:        "update managed by quota controller is denied",
			operation:   admissionv1.Update,
			oldRQ:       rqManaged,
			newRQ:       rqManagedNew,
			wantAllowed: false,
			system:      kubernetesQuotaController,
		},
		{
			name:        "update promotion to managed is denied",
			operation:   admissionv1.Update,
			oldRQ:       rq,
			newRQ:       rqManaged,
			wantAllowed: false,
		},
		{
			name:        "update demotion to unmanaged is denied",
			operation:   admissionv1.Update,
			oldRQ:       rqManaged,
			newRQ:       rq,
			wantAllowed: false,
		},
		{
			name:        "update promotion to managed by harvester controller is denied",
			operation:   admissionv1.Update,
			oldRQ:       rq,
			newRQ:       rqManaged,
			wantAllowed: false,
			system:      harvesterController,
		},
		{
			name:        "update demotion to unmanaged by harvester controller is denied",
			operation:   admissionv1.Update,
			oldRQ:       rqManaged,
			newRQ:       rq,
			wantAllowed: false,
			system:      harvesterController,
		},
		{
			name:        "update promotion to managed by namespace controller is denied",
			operation:   admissionv1.Update,
			oldRQ:       rq,
			newRQ:       rqManaged,
			wantAllowed: false,
			system:      kubernetesNamespaceController,
		},
		{
			name:        "update demotion to unmanaged by namespace controller is denied",
			operation:   admissionv1.Update,
			oldRQ:       rqManaged,
			newRQ:       rq,
			wantAllowed: false,
			system:      kubernetesNamespaceController,
		},
		{
			name:        "update promotion to managed by quota controller is denied",
			operation:   admissionv1.Update,
			oldRQ:       rq,
			newRQ:       rqManaged,
			wantAllowed: false,
			system:      kubernetesQuotaController,
		},
		{
			name:        "update demotion to unmanaged by quota controller is denied",
			operation:   admissionv1.Update,
			oldRQ:       rqManaged,
			newRQ:       rq,
			wantAllowed: false,
			system:      kubernetesQuotaController,
		},
		{
			name:        "update promotion to managed by api server is denied",
			operation:   admissionv1.Update,
			oldRQ:       rq,
			newRQ:       rqManaged,
			wantAllowed: false,
			system:      kubernetesAPIServer,
		},
		{
			name:        "update demotion to unmanaged by api server is denied",
			operation:   admissionv1.Update,
			oldRQ:       rqManaged,
			newRQ:       rq,
			wantAllowed: false,
			system:      kubernetesAPIServer,
		},
		{
			name:        "status update of managed is denied",
			operation:   admissionv1.Update,
			subresource: "status",
			oldRQ:       rqManaged,
			newRQ:       rqManaged,
			wantAllowed: false,
		},
		{
			name:        "status update of unmanaged is denied",
			operation:   admissionv1.Update,
			subresource: "status",
			oldRQ:       rq,
			newRQ:       rq,
			wantAllowed: false,
		},
		{
			name:        "status update of unmanaged by namespace controller is denied",
			operation:   admissionv1.Update,
			subresource: "status",
			oldRQ:       rq,
			newRQ:       rq,
			wantAllowed: false,
			system:      kubernetesNamespaceController,
		},
		{
			name:        "status update of unmanaged by quota controller is allowed",
			operation:   admissionv1.Update,
			subresource: "status",
			oldRQ:       rq,
			newRQ:       rq,
			wantAllowed: true,
			system:      kubernetesQuotaController,
		},
		{
			name:        "status update of managed by quota controller is allowed",
			operation:   admissionv1.Update,
			subresource: "status",
			oldRQ:       rqManaged,
			newRQ:       rqManaged,
			wantAllowed: true,
			system:      kubernetesQuotaController,
		},
		{
			name:        "status update of managed by harvester controller is allowed",
			operation:   admissionv1.Update,
			subresource: "status",
			oldRQ:       rqManaged,
			newRQ:       rqManaged,
			wantAllowed: true,
			system:      harvesterController,
		},
		{
			name:        "status update of managed by api server is allowed",
			operation:   admissionv1.Update,
			subresource: "status",
			oldRQ:       rqManaged,
			newRQ:       rqManaged,
			wantAllowed: true,
			system:      kubernetesAPIServer,
		},
		{
			name:        "status update of managed by namespace controller is denied",
			operation:   admissionv1.Update,
			subresource: "status",
			oldRQ:       rqManaged,
			newRQ:       rqManaged,
			wantAllowed: false,
			system:      kubernetesNamespaceController,
		},
		{
			name:        "status update promotion to managed is denied",
			operation:   admissionv1.Update,
			subresource: "status",
			oldRQ:       rq,
			newRQ:       rqManaged,
			wantAllowed: false,
		},
		{
			name:        "status update demotion to unmanaged is denied",
			operation:   admissionv1.Update,
			subresource: "status",
			oldRQ:       rqManaged,
			newRQ:       rq,
			wantAllowed: false,
		},
		{
			name:        "status update promotion to managed by quota controller is denied",
			operation:   admissionv1.Update,
			subresource: "status",
			oldRQ:       rq,
			newRQ:       rqManaged,
			wantAllowed: false,
			system:      kubernetesQuotaController,
		},
		{
			name:        "status update demotion to unmanaged by quota controller is denied",
			operation:   admissionv1.Update,
			subresource: "status",
			oldRQ:       rqManaged,
			newRQ:       rq,
			wantAllowed: false,
			system:      kubernetesQuotaController,
		},
		{
			name:        "status update promotion to managed by namespace controller is denied",
			operation:   admissionv1.Update,
			subresource: "status",
			oldRQ:       rq,
			newRQ:       rqManaged,
			wantAllowed: false,
			system:      kubernetesNamespaceController,
		},
		{
			name:        "status update demotion to unmanaged by namespace controller is denied",
			operation:   admissionv1.Update,
			subresource: "status",
			oldRQ:       rqManaged,
			newRQ:       rq,
			wantAllowed: false,
			system:      kubernetesNamespaceController,
		},
		{
			name:        "status update promotion to managed by api server is denied",
			operation:   admissionv1.Update,
			subresource: "status",
			oldRQ:       rq,
			newRQ:       rqManaged,
			wantAllowed: false,
			system:      kubernetesAPIServer,
		},
		{
			name:        "status update demotion to unmanaged by api server is denied",
			operation:   admissionv1.Update,
			subresource: "status",
			oldRQ:       rqManaged,
			newRQ:       rq,
			wantAllowed: false,
			system:      kubernetesAPIServer,
		},
		{
			name:        "status update promotion to managed by harvester controller is denied",
			operation:   admissionv1.Update,
			subresource: "status",
			oldRQ:       rq,
			newRQ:       rqManaged,
			wantAllowed: false,
			system:      harvesterController,
		},
		{
			name:        "status update demotion to unmanaged by harvester controller is denied",
			operation:   admissionv1.Update,
			subresource: "status",
			oldRQ:       rqManaged,
			newRQ:       rq,
			wantAllowed: false,
			system:      harvesterController,
		},

		// --- DELETE ---
		{
			name:        "delete unmanaged is allowed",
			operation:   admissionv1.Delete,
			oldRQ:       rq,
			wantAllowed: true,
		},
		{
			name:        "delete managed is denied",
			operation:   admissionv1.Delete,
			oldRQ:       rqManaged,
			wantAllowed: false,
		},
		{
			name:        "delete managed is allowed to namespace controller",
			operation:   admissionv1.Delete,
			oldRQ:       rqManaged,
			wantAllowed: true,
			system:      kubernetesNamespaceController,
		},
		{
			name:        "delete managed is denied to harvester controller",
			operation:   admissionv1.Delete,
			oldRQ:       rqManaged,
			wantAllowed: false,
			system:      harvesterController,
		},
		{
			name:        "delete managed is denied to api server controller",
			operation:   admissionv1.Delete,
			oldRQ:       rqManaged,
			wantAllowed: false,
			system:      kubernetesAPIServer,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			v := NewValidator()
			assert.Len(t, v.Admitters(), 1)

			req, err := createRequest(tt.oldRQ, tt.newRQ, tt.operation, tt.subresource)
			assert.NoError(t, err)
			if tt.system != "" {
				req = systemController(req, tt.system)
			}

			resp, err := v.Admitters()[0].Admit(req)
			if tt.wantErr {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, tt.wantAllowed, resp.Allowed)
		})
	}
}

func TestResourceQuotaValidatingWebhookIncludesStatusSubresource(t *testing.T) {
	t.Parallel()

	webhooks := NewValidator().ValidatingWebhook(admissionregistrationv1.WebhookClientConfig{})
	assert.Len(t, webhooks, 1)
	assert.Len(t, webhooks[0].Rules, 1)
	assert.Equal(t, []string{"resourcequotas", "resourcequotas/status"}, webhooks[0].Rules[0].Resources)
}

// systemController adds the kubernetes namespace controller user to the request
func systemController(request *admission.Request, name string) *admission.Request {
	newRq := *request
	newRq.UserInfo.Username = name
	return &newRq
}

// createRequest builds an admission.Request for a ResourceQuota operation.
func createRequest(oldObject, newObject *corev1.ResourceQuota, operation admissionv1.Operation, subresource string) (*admission.Request, error) {
	gvk := metav1.GroupVersionKind{Group: "", Version: "v1", Kind: "ResourceQuota"}
	gvr := metav1.GroupVersionResource{Group: "", Version: "v1", Resource: "resourcequotas"}
	req := &admission.Request{
		Context: context.Background(),
		AdmissionRequest: admissionv1.AdmissionRequest{
			Kind:            gvk,
			Resource:        gvr,
			RequestKind:     &gvk,
			RequestResource: &gvr,
			Operation:       operation,
			SubResource:     subresource,
			Object:          runtime.RawExtension{},
			OldObject:       runtime.RawExtension{},
		},
	}
	if newObject != nil {
		raw, err := json.Marshal(newObject)
		if err != nil {
			return nil, err
		}
		req.Object.Raw = raw
	}
	if oldObject != nil {
		raw, err := json.Marshal(oldObject)
		if err != nil {
			return nil, err
		}
		req.OldObject.Raw = raw
	}
	return req, nil
}

// makeObject builds a ResourceQuota for testing purposes.
func makeObject(name, namespace string, labels map[string]string, hard corev1.ResourceList) *corev1.ResourceQuota {
	return &corev1.ResourceQuota{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: namespace,
			Labels:    labels,
		},
		Spec: corev1.ResourceQuotaSpec{
			Hard: hard,
		},
	}
}

// markerLabels returns the label map that identifies a Rancher-managed ResourceQuota.
func markerLabels() map[string]string {
	return map[string]string{defaultResourceQuotaLabel: "true"}
}
