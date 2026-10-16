# Distroless non-root image for running the static Go admission webhook
FROM gcr.io/distroless/static-debian12:nonroot

WORKDIR /
COPY bin/webhook /webhook

# Run as non-root user (distroless nonroot UID is 65532)
USER 65532:65532

EXPOSE 8443

ENTRYPOINT ["/webhook"]
