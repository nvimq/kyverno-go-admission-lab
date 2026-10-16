package admission

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestValidatePod(t *testing.T) {
	tests := []struct {
		name          string
		pod           *corev1.Pod
		wantViolate   bool
		expectedMatch string
	}{
		{
			name: "compliant basic pod",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "compliant"},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{
						{Name: "app", Image: "nginx:1.27.0"},
					},
				},
			},
			wantViolate: false,
		},
		{
			name: "compliant pod with explicit safe securityContext",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "compliant-safe"},
				Spec: corev1.PodSpec{
					SecurityContext: &corev1.PodSecurityContext{
						RunAsNonRoot: new(true),
						RunAsUser:    new(int64(10001)),
						SeccompProfile: &corev1.SeccompProfile{
							Type: corev1.SeccompProfileTypeRuntimeDefault,
						},
					},
					Containers: []corev1.Container{
						{
							Name:  "app",
							Image: "nginx:1.27.0",
							SecurityContext: &corev1.SecurityContext{
								AllowPrivilegeEscalation: new(false),
								ReadOnlyRootFilesystem:   new(true),
								Capabilities: &corev1.Capabilities{
									Drop: []corev1.Capability{"ALL"},
									Add:  []corev1.Capability{"NET_BIND_SERVICE"},
								},
							},
						},
					},
				},
			},
			wantViolate: false,
		},
		{
			name: "reject hostNetwork",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "bad-hostnet"},
				Spec: corev1.PodSpec{
					HostNetwork: true,
					Containers:  []corev1.Container{{Name: "app", Image: "nginx:1.27.0"}},
				},
			},
			wantViolate:   true,
			expectedMatch: "hostNetwork",
		},
		{
			name: "reject hostPID",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "bad-hostpid"},
				Spec: corev1.PodSpec{
					HostPID:    true,
					Containers: []corev1.Container{{Name: "app", Image: "nginx:1.27.0"}},
				},
			},
			wantViolate:   true,
			expectedMatch: "hostPID",
		},
		{
			name: "reject hostIPC",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "bad-hostipc"},
				Spec: corev1.PodSpec{
					HostIPC:    true,
					Containers: []corev1.Container{{Name: "app", Image: "nginx:1.27.0"}},
				},
			},
			wantViolate:   true,
			expectedMatch: "hostIPC",
		},
		{
			name: "reject pod-level runAsUser 0",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "bad-pod-root"},
				Spec: corev1.PodSpec{
					SecurityContext: &corev1.PodSecurityContext{
						RunAsUser: new(int64(0)),
					},
					Containers: []corev1.Container{{Name: "app", Image: "nginx:1.27.0"}},
				},
			},
			wantViolate:   true,
			expectedMatch: "spec.securityContext.runAsUser: 0",
		},
		{
			name: "reject pod-level runAsNonRoot false",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "bad-pod-nonroot-false"},
				Spec: corev1.PodSpec{
					SecurityContext: &corev1.PodSecurityContext{
						RunAsNonRoot: new(false),
					},
					Containers: []corev1.Container{{Name: "app", Image: "nginx:1.27.0"}},
				},
			},
			wantViolate:   true,
			expectedMatch: "runAsNonRoot cannot be explicitly set to false",
		},
		{
			name: "reject container-level runAsUser 0",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "bad-container-root"},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{
						{
							Name:  "app",
							Image: "nginx:1.27.0",
							SecurityContext: &corev1.SecurityContext{
								RunAsUser: new(int64(0)),
							},
						},
					},
				},
			},
			wantViolate:   true,
			expectedMatch: "container \"app\" specifies runAsUser: 0",
		},
		{
			name: "reject container-level privileged",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "bad-privileged"},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{
						{
							Name:  "app",
							Image: "nginx:1.27.0",
							SecurityContext: &corev1.SecurityContext{
								Privileged: new(true),
							},
						},
					},
				},
			},
			wantViolate:   true,
			expectedMatch: "container \"app\" specifies privileged: true",
		},
		{
			name: "reject container-level allowPrivilegeEscalation true",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "bad-priv-esc"},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{
						{
							Name:  "app",
							Image: "nginx:1.27.0",
							SecurityContext: &corev1.SecurityContext{
								AllowPrivilegeEscalation: new(true),
							},
						},
					},
				},
			},
			wantViolate:   true,
			expectedMatch: "container \"app\" specifies allowPrivilegeEscalation: true",
		},
		{
			name: "reject dangerous capability SYS_ADMIN",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "bad-cap-sys-admin"},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{
						{
							Name:  "app",
							Image: "nginx:1.27.0",
							SecurityContext: &corev1.SecurityContext{
								Capabilities: &corev1.Capabilities{
									Add: []corev1.Capability{"CAP_SYS_ADMIN"},
								},
							},
						},
					},
				},
			},
			wantViolate:   true,
			expectedMatch: "requests dangerous capability \"CAP_SYS_ADMIN\"",
		},
		{
			name: "reject dangerous capability NET_ADMIN",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "bad-cap-net-admin"},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{
						{
							Name:  "app",
							Image: "nginx:1.27.0",
							SecurityContext: &corev1.SecurityContext{
								Capabilities: &corev1.Capabilities{
									Add: []corev1.Capability{"NET_ADMIN"},
								},
							},
						},
					},
				},
			},
			wantViolate:   true,
			expectedMatch: "requests dangerous capability \"NET_ADMIN\"",
		},
		{
			name: "reject dangerous capability in initContainer",
			pod: &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "bad-init-cap"},
				Spec: corev1.PodSpec{
					InitContainers: []corev1.Container{
						{
							Name:  "init-setup",
							Image: "busybox:1.36.1",
							SecurityContext: &corev1.SecurityContext{
								Capabilities: &corev1.Capabilities{
									Add: []corev1.Capability{"ALL"},
								},
							},
						},
					},
					Containers: []corev1.Container{
						{Name: "app", Image: "nginx:1.27.0"},
					},
				},
			},
			wantViolate:   true,
			expectedMatch: "initContainer \"init-setup\" requests dangerous capability \"ALL\"",
		},
		{
			name:          "nil pod",
			pod:           nil,
			wantViolate:   true,
			expectedMatch: "pod object is nil",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			violations := ValidatePod(tc.pod)
			if tc.wantViolate {
				if len(violations) == 0 {
					t.Fatalf("expected violations, got none")
				}
				allViolations := strings.Join(violations, "; ")
				if !strings.Contains(allViolations, tc.expectedMatch) {
					t.Errorf("expected violation containing %q, got: %s", tc.expectedMatch, allViolations)
				}
			} else {
				if len(violations) > 0 {
					t.Fatalf("expected no violations, got: %v", violations)
				}
			}
		})
	}
}
