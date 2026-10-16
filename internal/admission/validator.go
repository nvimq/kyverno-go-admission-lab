package admission

import (
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
)

// dangerousCapabilities lists Linux capabilities that pose privilege escalation,
// container breakout, or host compromise risks in restricted environments.
var dangerousCapabilities = map[string]struct{}{
	"ALL":          {},
	"SYS_ADMIN":    {},
	"NET_ADMIN":    {},
	"SYS_PTRACE":   {},
	"SYS_RAWIO":    {},
	"SYS_BOOT":     {},
	"SYS_MODULE":   {},
	"DAC_OVERRIDE": {},
	"NET_RAW":      {},
}

func normalizeCap(capName corev1.Capability) string {
	s := strings.ToUpper(strings.TrimSpace(string(capName)))
	s = strings.TrimPrefix(s, "CAP_")
	return s
}

// ValidatePod checks whether a Pod adheres to non-negotiable security boundaries.
// It returns a slice of violation descriptions. If the slice is empty, the pod is compliant.
func ValidatePod(pod *corev1.Pod) []string {
	var violations []string

	if pod == nil {
		return []string{"pod object is nil"}
	}

	// 1. Host namespace sharing checks
	if pod.Spec.HostNetwork {
		violations = append(violations, "spec.hostNetwork is forbidden in restricted security profile")
	}
	if pod.Spec.HostPID {
		violations = append(violations, "spec.hostPID is forbidden in restricted security profile")
	}
	if pod.Spec.HostIPC {
		violations = append(violations, "spec.hostIPC is forbidden in restricted security profile")
	}

	// 2. Pod-level securityContext checks
	if pod.Spec.SecurityContext != nil {
		if pod.Spec.SecurityContext.RunAsUser != nil && *pod.Spec.SecurityContext.RunAsUser == 0 {
			violations = append(violations, "spec.securityContext.runAsUser: 0 (root user) is forbidden")
		}
		if pod.Spec.SecurityContext.RunAsNonRoot != nil && !*pod.Spec.SecurityContext.RunAsNonRoot {
			violations = append(violations, "spec.securityContext.runAsNonRoot cannot be explicitly set to false")
		}
	}

	// 3. Container-level checks
	checkContainer := func(prefix string, c *corev1.Container) {
		if c.SecurityContext == nil {
			return
		}

		sc := c.SecurityContext
		if sc.RunAsUser != nil && *sc.RunAsUser == 0 {
			violations = append(violations, fmt.Sprintf("%s %q specifies runAsUser: 0 (root user), which is forbidden", prefix, c.Name))
		}
		if sc.RunAsNonRoot != nil && !*sc.RunAsNonRoot {
			violations = append(violations, fmt.Sprintf("%s %q specifies runAsNonRoot: false, which is forbidden", prefix, c.Name))
		}
		if sc.Privileged != nil && *sc.Privileged {
			violations = append(violations, fmt.Sprintf("%s %q specifies privileged: true, which is forbidden", prefix, c.Name))
		}
		if sc.AllowPrivilegeEscalation != nil && *sc.AllowPrivilegeEscalation {
			violations = append(violations, fmt.Sprintf("%s %q specifies allowPrivilegeEscalation: true, which is forbidden", prefix, c.Name))
		}

		if sc.Capabilities != nil {
			for _, addCap := range sc.Capabilities.Add {
				norm := normalizeCap(addCap)
				if _, dangerous := dangerousCapabilities[norm]; dangerous {
					violations = append(violations, fmt.Sprintf("%s %q requests dangerous capability %q (CAP_%s), which is forbidden", prefix, c.Name, addCap, norm))
				}
			}
		}
	}

	for i := range pod.Spec.InitContainers {
		checkContainer("initContainer", &pod.Spec.InitContainers[i])
	}
	for i := range pod.Spec.Containers {
		checkContainer("container", &pod.Spec.Containers[i])
	}
	for i := range pod.Spec.EphemeralContainers {
		checkContainer("ephemeralContainer", (*corev1.Container)(&pod.Spec.EphemeralContainers[i].EphemeralContainerCommon))
	}

	return violations
}
