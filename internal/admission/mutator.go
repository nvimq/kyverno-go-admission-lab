package admission

import (
	"encoding/json"
	"fmt"
	"strings"

	"gomodules.xyz/jsonpatch/v2"
	corev1 "k8s.io/api/core/v1"
)

func hasDropAll(caps []corev1.Capability) bool {
	for _, c := range caps {
		if strings.EqualFold(string(c), "ALL") {
			return true
		}
	}
	return false
}

// MutatePod applies restricted securityContext defaults to the Pod and its containers
// without overriding any explicit safe values. It calculates an RFC 6902 JSONPatch
// against the original raw JSON representation.
func MutatePod(originalJSON []byte, pod *corev1.Pod) ([]byte, error) {
	if pod == nil {
		return nil, fmt.Errorf("pod is nil")
	}

	mutated := pod.DeepCopy()

	// 1. Pod-level security context defaults
	if mutated.Spec.SecurityContext == nil {
		mutated.Spec.SecurityContext = &corev1.PodSecurityContext{}
	}

	if mutated.Spec.SecurityContext.SeccompProfile == nil {
		mutated.Spec.SecurityContext.SeccompProfile = &corev1.SeccompProfile{
			Type: corev1.SeccompProfileTypeRuntimeDefault,
		}
	}

	if mutated.Spec.SecurityContext.RunAsNonRoot == nil {
		mutated.Spec.SecurityContext.RunAsNonRoot = new(true)
	}

	// 2. Container-level security context defaults
	mutateContainer := func(c *corev1.Container) {
		if c.SecurityContext == nil {
			c.SecurityContext = &corev1.SecurityContext{}
		}

		// allowPrivilegeEscalation: default false if not explicitly set
		if c.SecurityContext.AllowPrivilegeEscalation == nil {
			c.SecurityContext.AllowPrivilegeEscalation = new(false)
		}

		// runAsNonRoot: default true if not explicitly set
		if c.SecurityContext.RunAsNonRoot == nil {
			c.SecurityContext.RunAsNonRoot = new(true)
		}

		// capabilities: ensure ALL is dropped
		if c.SecurityContext.Capabilities == nil {
			c.SecurityContext.Capabilities = &corev1.Capabilities{
				Drop: []corev1.Capability{"ALL"},
			}
		} else if !hasDropAll(c.SecurityContext.Capabilities.Drop) {
			c.SecurityContext.Capabilities.Drop = append(c.SecurityContext.Capabilities.Drop, "ALL")
		}

		// seccompProfile: default to RuntimeDefault if not set at container or pod level
		if c.SecurityContext.SeccompProfile == nil && mutated.Spec.SecurityContext.SeccompProfile == nil {
			c.SecurityContext.SeccompProfile = &corev1.SeccompProfile{
				Type: corev1.SeccompProfileTypeRuntimeDefault,
			}
		}

		// readOnlyRootFilesystem: default to true when omitted.
		// Note: If workload author explicitly sets readOnlyRootFilesystem: false,
		// we preserve that choice and do not override.
		if c.SecurityContext.ReadOnlyRootFilesystem == nil {
			c.SecurityContext.ReadOnlyRootFilesystem = new(true)
		}
	}

	for i := range mutated.Spec.InitContainers {
		mutateContainer(&mutated.Spec.InitContainers[i])
	}
	for i := range mutated.Spec.Containers {
		mutateContainer(&mutated.Spec.Containers[i])
	}
	for i := range mutated.Spec.EphemeralContainers {
		mutateContainer((*corev1.Container)(&mutated.Spec.EphemeralContainers[i].EphemeralContainerCommon))
	}

	mutatedJSON, err := json.Marshal(mutated)
	if err != nil {
		return nil, fmt.Errorf("marshaling mutated pod: %w", err)
	}

	// Calculate JSONPatch between original and mutated pod JSON
	patchOps, err := jsonpatch.CreatePatch(originalJSON, mutatedJSON)
	if err != nil {
		return nil, fmt.Errorf("creating JSONPatch: %w", err)
	}

	if len(patchOps) == 0 {
		return nil, nil
	}

	patchData, err := json.Marshal(patchOps)
	if err != nil {
		return nil, fmt.Errorf("marshaling patch operations: %w", err)
	}

	return patchData, nil
}
