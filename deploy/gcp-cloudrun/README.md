# GCP Cloud Run Deploy Plugin

Deploys the shared portable Docker image (`deploy/docker/Dockerfile`) on Google Cloud Run (gen2, session affinity for WebSockets, non-root read-only rootfs, Secret Manager injection for `MSB_API_KEY`).

Replace the `spookbox.example.com` placeholder in `SPOOKBOX_ALLOWED_HOSTS` and `SPOOKBOX_ALLOWED_ORIGINS` inside `service.yaml` with your Cloud Run or load-balancer hostname before deploying.

> **Phase 0 Gate:** Keep ingress restricted (IAM / IAP) until Phase 1 adds OIDC authentication (`ANSSI Domains 4, 8, 16`).
