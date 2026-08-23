# Cloud-Native CI/CD Workflow

Model Guard integrates a complete end-to-end cloud-native pipeline. This ensures that every code change is validated, built reproducibly, and safely deployed to Kubernetes with full observability attached.

## The Pipeline Lifecycle

1. **Developer pushes code**
   A commit is pushed to the repository tracking branch (e.g., `main`).

2. **Jenkins Trigger & Checkout**
   Jenkins detects the change and triggers a build. It checks out the latest SCM commit.

3. **Automated Tests (Pytest)**
   Jenkins provisions the python virtual environment, installs dependencies, and runs the `pytest` suite. 
   **Safety Net**: The pipeline executes with `set -e` equivalent logic. If any test fails, the CI pipeline halts and marks the build as `FAILED`. No broken code advances.

4. **Docker Build (Reproducible Tagging)**
   The code is packaged into a Docker image. Instead of pushing `latest`, the pipeline automatically overrides the image tag with the `BUILD_ID` (e.g., `model-guard:42`). This guarantees exact version traceability between the CI pipeline run and the code running in the cluster.

5. **Container Validation**
   Before modifying the cluster state, Jenkins runs a transient container locally. It checks the `/health` and `/ready` endpoints. If the application crashes on startup (e.g., due to a syntax error or a bad config), the build fails here.

6. **Deploy to Kubernetes (Helm)**
   The pipeline executes `helm upgrade --install model-guard ./helm/model-guard --set image.tag=${env.BUILD_ID} --wait --timeout 3m`.
   **Safety Net**: The `--wait` flag forces Helm to pause until the Kubernetes deployment successfully reaches a ready state (meaning the `/ready` probes on the new pods pass). If the new pods CrashLoopBackOff or hang, Helm fails the command, and the Jenkins pipeline fails. This prevents traffic from being routed to dead pods.

7. **Prometheus Scraping**
   Upon successful deployment, the Helm chart automatically attaches `prometheus.io/scrape: "true"` annotations to the Kubernetes Service. An auto-discovering Prometheus cluster immediately detects the new service endpoints and begins scraping `/metrics`.

8. **Grafana Dashboards**
   The pre-configured Grafana Dashboard visualizes the live metrics. The deployment is fully observable immediately after completion.

## Diagnosing Deployment Failures

If the `Deploy to Kubernetes` stage fails in Jenkins, it means the application did not become ready within 3 minutes. To diagnose:

1. **Check Pod Status**: 
   ```bash
   kubectl get pods -l app.kubernetes.io/name=model-guard
   ```
2. **Describe Pods** to see if readiness probes are failing or if the image couldn't be pulled:
   ```bash
   kubectl describe pod <failing-pod-name>
   ```
3. **View Logs** for runtime crashes:
   ```bash
   kubectl logs <failing-pod-name>
   ```
4. **Helm Status**:
   ```bash
   helm status model-guard
   helm history model-guard
   ```

Because Helm operates atomically, an aborted deployment leaves the previous healthy replica set online, preserving zero-downtime availability for end-users.
