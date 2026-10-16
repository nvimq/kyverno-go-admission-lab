apiVersion: admissionregistration.k8s.io/v1
kind: MutatingWebhookConfiguration
metadata:
  name: kyverno-lab-mutating-webhook
  labels:
    app.kubernetes.io/name: kyverno-lab-webhook
webhooks:
- name: mutate.kyverno-lab.security.internal
  clientConfig:
    service:
      name: kyverno-lab-webhook
      namespace: kyverno-lab
      path: /mutate
      port: 443
    caBundle: ${CA_BUNDLE}
  rules:
  - operations: ["CREATE"]
    apiGroups: [""]
    apiVersions: ["v1"]
    resources: ["pods"]
    scope: "Namespaced"
  admissionReviewVersions: ["v1"]
  sideEffects: None
  timeoutSeconds: 5
  failurePolicy: Fail
  namespaceSelector:
    matchExpressions:
    - key: admission.kyverno-lab.io/enabled
      operator: In
      values: ["true"]
    - key: kubernetes.io/metadata.name
      operator: NotIn
      values:
      - kube-system
      - kube-public
      - kube-node-lease
      - kyverno
      - kyverno-lab
