package admission

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
)

var (
	runtimeScheme = runtime.NewScheme()
	codecs        = serializer.NewCodecFactory(runtimeScheme)
	deserializer  = codecs.UniversalDeserializer()
)

// Handler processes admission review requests for pods.
type Handler struct {
	Logger *log.Logger
}

// NewHandler creates a new admission Handler.
func NewHandler(logger *log.Logger) *Handler {
	if logger == nil {
		logger = log.Default()
	}
	return &Handler{Logger: logger}
}

// HandleMutate handles /mutate admission requests.
func (h *Handler) HandleMutate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	contentType := r.Header.Get("Content-Type")
	if !strings.HasPrefix(contentType, "application/json") {
		http.Error(w, "invalid Content-Type, expected application/json", http.StatusBadRequest)
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024*1024))
	if err != nil {
		h.Logger.Printf("error reading request body: %v", err)
		http.Error(w, fmt.Sprintf("could not read request body: %v", err), http.StatusBadRequest)
		return
	}

	var admissionReviewReq admissionv1.AdmissionReview
	if err := json.Unmarshal(body, &admissionReviewReq); err != nil {
		h.Logger.Printf("error unmarshaling AdmissionReview: %v", err)
		http.Error(w, fmt.Sprintf("could not decode admission review: %v", err), http.StatusBadRequest)
		return
	}

	req := admissionReviewReq.Request
	if req == nil {
		http.Error(w, "nil admission request", http.StatusBadRequest)
		return
	}

	admissionReviewResp := admissionv1.AdmissionReview{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "admission.k8s.io/v1",
			Kind:       "AdmissionReview",
		},
		Response: &admissionv1.AdmissionResponse{
			UID: req.UID,
		},
	}

	// Only evaluate Pod CREATE or UPDATE operations
	if req.Kind.Kind != "Pod" {
		admissionReviewResp.Response.Allowed = true
		h.writeResponse(w, &admissionReviewResp)
		return
	}

	var pod corev1.Pod
	if err := json.Unmarshal(req.Object.Raw, &pod); err != nil {
		h.Logger.Printf("error unmarshaling Pod from raw object: %v", err)
		admissionReviewResp.Response.Allowed = false
		admissionReviewResp.Response.Result = &metav1.Status{
			Status:  metav1.StatusFailure,
			Code:    http.StatusBadRequest,
			Reason:  metav1.StatusReasonBadRequest,
			Message: fmt.Sprintf("could not unmarshal Pod object: %v", err),
		}
		h.writeResponse(w, &admissionReviewResp)
		return
	}

	podName := pod.Name
	if podName == "" && pod.GenerateName != "" {
		podName = pod.GenerateName + "*"
	}

	// 1. Validation phase (reject dangerous or explicitly non-compliant configurations)
	violations := ValidatePod(&pod)
	if len(violations) > 0 {
		reasonMessage := fmt.Sprintf("admission rejected by kyverno-lab-webhook: %s", strings.Join(violations, "; "))
		h.Logger.Printf("REJECT pod=%s/%s reason=%s", req.Namespace, podName, reasonMessage)
		admissionReviewResp.Response.Allowed = false
		admissionReviewResp.Response.Result = &metav1.Status{
			Status:  metav1.StatusFailure,
			Code:    http.StatusForbidden,
			Reason:  metav1.StatusReasonForbidden,
			Message: reasonMessage,
		}
		h.writeResponse(w, &admissionReviewResp)
		return
	}

	// 2. Mutation phase (inject restricted defaults without overriding explicit safe values)
	patchBytes, err := MutatePod(req.Object.Raw, &pod)
	if err != nil {
		h.Logger.Printf("error generating patch for pod=%s/%s: %v", req.Namespace, podName, err)
		admissionReviewResp.Response.Allowed = false
		admissionReviewResp.Response.Result = &metav1.Status{
			Status:  metav1.StatusFailure,
			Code:    http.StatusInternalServerError,
			Reason:  metav1.StatusReasonInternalError,
			Message: fmt.Sprintf("error mutating pod: %v", err),
		}
		h.writeResponse(w, &admissionReviewResp)
		return
	}

	admissionReviewResp.Response.Allowed = true
	if len(patchBytes) > 0 {
		patchType := admissionv1.PatchTypeJSONPatch
		admissionReviewResp.Response.PatchType = &patchType
		admissionReviewResp.Response.Patch = patchBytes
		h.Logger.Printf("MUTATE pod=%s/%s applied %d patch bytes", req.Namespace, podName, len(patchBytes))
	} else {
		h.Logger.Printf("ALLOW pod=%s/%s (no mutation needed)", req.Namespace, podName)
	}

	h.writeResponse(w, &admissionReviewResp)
}

func (h *Handler) writeResponse(w http.ResponseWriter, review *admissionv1.AdmissionReview) {
	respBytes, err := json.Marshal(review)
	if err != nil {
		h.Logger.Printf("error marshaling admission response: %v", err)
		http.Error(w, "internal server error marshaling response", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respBytes)
}

// NewRouter registers the admission and health endpoints.
func NewRouter(h *Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/mutate", h.HandleMutate)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	return mux
}
