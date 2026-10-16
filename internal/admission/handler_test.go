package admission

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
)

func createAdmissionReviewRequest(pod *corev1.Pod, uid types.UID) []byte {
	podRaw, _ := json.Marshal(pod)
	review := admissionv1.AdmissionReview{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "admission.k8s.io/v1",
			Kind:       "AdmissionReview",
		},
		Request: &admissionv1.AdmissionRequest{
			UID: uid,
			Kind: metav1.GroupVersionKind{
				Group:   "",
				Version: "v1",
				Kind:    "Pod",
			},
			Resource: metav1.GroupVersionResource{
				Group:    "",
				Version:  "v1",
				Resource: "pods",
			},
			Operation: admissionv1.Create,
			Object: runtime.RawExtension{
				Raw: podRaw,
			},
		},
	}
	data, _ := json.Marshal(review)
	return data
}

func TestHandler_HandleMutate(t *testing.T) {
	logger := log.New(io.Discard, "", 0)
	h := NewHandler(logger)
	router := NewRouter(h)
	ts := httptest.NewServer(router)
	defer ts.Close()

	t.Run("successful mutation of compliant pod", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "nginx-demo", Namespace: "kyverno-lab-demo"},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{
					{Name: "web", Image: "nginx:1.27.0"},
				},
			},
		}

		reqBody := createAdmissionReviewRequest(pod, "test-uid-101")
		resp, err := http.Post(ts.URL+"/mutate", "application/json", bytes.NewReader(reqBody))
		if err != nil {
			t.Fatalf("HTTP POST /mutate failed: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 OK, got: %d", resp.StatusCode)
		}

		var reviewResp admissionv1.AdmissionReview
		if err := json.NewDecoder(resp.Body).Decode(&reviewResp); err != nil {
			t.Fatalf("decoding response failed: %v", err)
		}

		if reviewResp.Response == nil {
			t.Fatal("response field is nil")
		}
		if reviewResp.Response.UID != "test-uid-101" {
			t.Errorf("expected UID 'test-uid-101', got: %s", reviewResp.Response.UID)
		}
		if !reviewResp.Response.Allowed {
			t.Errorf("expected Allowed: true, got false. Result: %v", reviewResp.Response.Result)
		}
		if reviewResp.Response.PatchType == nil || *reviewResp.Response.PatchType != admissionv1.PatchTypeJSONPatch {
			t.Errorf("expected JSONPatch patchType, got: %v", reviewResp.Response.PatchType)
		}
		if len(reviewResp.Response.Patch) == 0 {
			t.Error("expected non-empty patch")
		}
	})

	t.Run("reject pod with privileged: true", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "bad-privileged", Namespace: "kyverno-lab-demo"},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{
					{
						Name:  "web",
						Image: "nginx:1.27.0",
						SecurityContext: &corev1.SecurityContext{
							Privileged: new(true),
						},
					},
				},
			},
		}

		reqBody := createAdmissionReviewRequest(pod, "test-uid-102")
		resp, err := http.Post(ts.URL+"/mutate", "application/json", bytes.NewReader(reqBody))
		if err != nil {
			t.Fatalf("HTTP POST /mutate failed: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 OK, got: %d", resp.StatusCode)
		}

		var reviewResp admissionv1.AdmissionReview
		if err := json.NewDecoder(resp.Body).Decode(&reviewResp); err != nil {
			t.Fatalf("decoding response failed: %v", err)
		}

		if reviewResp.Response == nil {
			t.Fatal("response field is nil")
		}
		if reviewResp.Response.Allowed {
			t.Error("expected Allowed: false for privileged container, got true")
		}
		if reviewResp.Response.Result == nil || reviewResp.Response.Result.Code != http.StatusForbidden {
			t.Errorf("expected status code 403 Forbidden, got: %v", reviewResp.Response.Result)
		}
		if !strings.Contains(reviewResp.Response.Result.Message, "privileged: true") {
			t.Errorf("expected message mentioning privileged: true, got: %s", reviewResp.Response.Result.Message)
		}
	})

	t.Run("reject pod with hostNetwork: true", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "bad-hostnet", Namespace: "kyverno-lab-demo"},
			Spec: corev1.PodSpec{
				HostNetwork: true,
				Containers: []corev1.Container{
					{Name: "web", Image: "nginx:1.27.0"},
				},
			},
		}

		reqBody := createAdmissionReviewRequest(pod, "test-uid-103")
		resp, err := http.Post(ts.URL+"/mutate", "application/json", bytes.NewReader(reqBody))
		if err != nil {
			t.Fatalf("HTTP POST /mutate failed: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()

		var reviewResp admissionv1.AdmissionReview
		if err := json.NewDecoder(resp.Body).Decode(&reviewResp); err != nil {
			t.Fatalf("decoding response failed: %v", err)
		}

		if reviewResp.Response.Allowed {
			t.Error("expected Allowed: false for hostNetwork, got true")
		}
		if !strings.Contains(reviewResp.Response.Result.Message, "hostNetwork") {
			t.Errorf("expected message mentioning hostNetwork, got: %s", reviewResp.Response.Result.Message)
		}
	})

	t.Run("allow non-pod resources without mutation", func(t *testing.T) {
		review := admissionv1.AdmissionReview{
			TypeMeta: metav1.TypeMeta{
				APIVersion: "admission.k8s.io/v1",
				Kind:       "AdmissionReview",
			},
			Request: &admissionv1.AdmissionRequest{
				UID: "test-uid-service",
				Kind: metav1.GroupVersionKind{
					Group:   "",
					Version: "v1",
					Kind:    "ConfigMap",
				},
			},
		}
		data, _ := json.Marshal(review)

		resp, err := http.Post(ts.URL+"/mutate", "application/json", bytes.NewReader(data))
		if err != nil {
			t.Fatalf("HTTP POST failed: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()

		var reviewResp admissionv1.AdmissionReview
		_ = json.NewDecoder(resp.Body).Decode(&reviewResp)
		if !reviewResp.Response.Allowed {
			t.Error("expected non-pod resource to be allowed")
		}
		if len(reviewResp.Response.Patch) > 0 {
			t.Error("expected no patch on non-pod resource")
		}
	})

	t.Run("method not allowed on GET /mutate", func(t *testing.T) {
		resp, err := http.Get(ts.URL + "/mutate")
		if err != nil {
			t.Fatalf("GET /mutate failed: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("expected 405 MethodNotAllowed, got: %d", resp.StatusCode)
		}
	})

	t.Run("bad request on non-json content type", func(t *testing.T) {
		resp, err := http.Post(ts.URL+"/mutate", "text/plain", strings.NewReader("bad"))
		if err != nil {
			t.Fatalf("POST /mutate failed: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("expected 400 BadRequest, got: %d", resp.StatusCode)
		}
	})

	t.Run("health and ready endpoints", func(t *testing.T) {
		for _, path := range []string{"/healthz", "/readyz"} {
			resp, err := http.Get(ts.URL + path)
			if err != nil {
				t.Fatalf("GET %s failed: %v", path, err)
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != http.StatusOK {
				t.Errorf("expected 200 for %s, got: %d", path, resp.StatusCode)
			}
			body, _ := io.ReadAll(resp.Body)
			if strings.TrimSpace(string(body)) != "ok" {
				t.Errorf("expected 'ok', got: %q", string(body))
			}
		}
	})
}
