package admission

import (
	"encoding/json"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestMutatePod(t *testing.T) {
	t.Run("bare pod receives restricted defaults", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "test-pod", Namespace: "default"},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{
					{Name: "app", Image: "nginx:1.27.0"},
				},
			},
		}

		rawJSON, err := json.Marshal(pod)
		if err != nil {
			t.Fatalf("failed to marshal pod: %v", err)
		}

		patchData, err := MutatePod(rawJSON, pod)
		if err != nil {
			t.Fatalf("MutatePod failed: %v", err)
		}

		if len(patchData) == 0 {
			t.Fatalf("expected non-empty patch for bare pod")
		}

		patchStr := string(patchData)
		// Check expected fields in patch
		expectedFragments := []string{
			`"path":"/spec/securityContext"`,
			`"allowPrivilegeEscalation":false`,
			`"readOnlyRootFilesystem":true`,
			`"runAsNonRoot":true`,
			`"type":"RuntimeDefault"`,
			`"drop":["ALL"]`,
		}

		for _, frag := range expectedFragments {
			if !strings.Contains(patchStr, frag) {
				t.Errorf("expected patch to contain %s, got:\n%s", frag, patchStr)
			}
		}
	})

	t.Run("explicit safe values are preserved without override", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "safe-custom", Namespace: "default"},
			Spec: corev1.PodSpec{
				SecurityContext: &corev1.PodSecurityContext{
					RunAsNonRoot: new(true),
					RunAsUser:    new(int64(2000)),
					SeccompProfile: &corev1.SeccompProfile{
						Type: corev1.SeccompProfileTypeRuntimeDefault,
					},
				},
				Containers: []corev1.Container{
					{
						Name:  "app",
						Image: "nginx:1.27.0",
						SecurityContext: &corev1.SecurityContext{
							// Explicit false for app that needs writable root filesystem
							ReadOnlyRootFilesystem:   new(false),
							AllowPrivilegeEscalation: new(false),
							RunAsUser:                new(int64(2000)),
							RunAsNonRoot:             new(true),
							Capabilities: &corev1.Capabilities{
								Add:  []corev1.Capability{"NET_BIND_SERVICE"},
								Drop: []corev1.Capability{"ALL"},
							},
							SeccompProfile: &corev1.SeccompProfile{
								Type: corev1.SeccompProfileTypeRuntimeDefault,
							},
						},
					},
				},
			},
		}

		rawJSON, err := json.Marshal(pod)
		if err != nil {
			t.Fatalf("failed to marshal pod: %v", err)
		}

		patchData, err := MutatePod(rawJSON, pod)
		if err != nil {
			t.Fatalf("MutatePod failed: %v", err)
		}

		// When all safe fields are already present, no patch should be produced
		if len(patchData) != 0 {
			t.Fatalf("expected empty patch for fully specified safe pod, got: %s", string(patchData))
		}
	})

	t.Run("readOnlyRootFilesystem explicit false is not overridden to true", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "writable-root", Namespace: "default"},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{
					{
						Name:  "app",
						Image: "nginx:1.27.0",
						SecurityContext: &corev1.SecurityContext{
							ReadOnlyRootFilesystem: new(false),
						},
					},
				},
			},
		}

		rawJSON, err := json.Marshal(pod)
		if err != nil {
			t.Fatalf("failed to marshal pod: %v", err)
		}

		patchData, err := MutatePod(rawJSON, pod)
		if err != nil {
			t.Fatalf("MutatePod failed: %v", err)
		}

		patchStr := string(patchData)
		if strings.Contains(patchStr, `"readOnlyRootFilesystem":true`) {
			t.Errorf("webhook overrode explicit readOnlyRootFilesystem: false! Patch: %s", patchStr)
		}
	})

	t.Run("initContainers are also mutated", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "with-init", Namespace: "default"},
			Spec: corev1.PodSpec{
				InitContainers: []corev1.Container{
					{Name: "init-worker", Image: "busybox:1.36.1"},
				},
				Containers: []corev1.Container{
					{Name: "main-worker", Image: "busybox:1.36.1"},
				},
			},
		}

		rawJSON, err := json.Marshal(pod)
		if err != nil {
			t.Fatalf("failed to marshal pod: %v", err)
		}

		patchData, err := MutatePod(rawJSON, pod)
		if err != nil {
			t.Fatalf("MutatePod failed: %v", err)
		}

		patchStr := string(patchData)
		if !strings.Contains(patchStr, "/spec/initContainers/0/securityContext") {
			t.Errorf("expected patch to mutate initContainer, got:\n%s", patchStr)
		}
		if !strings.Contains(patchStr, "/spec/containers/0/securityContext") {
			t.Errorf("expected patch to mutate main container, got:\n%s", patchStr)
		}
	})
}
