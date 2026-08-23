# Model Guard Helm Chart

This Helm chart deploys the Model Guard application on a Kubernetes cluster. 

## Chart Structure

- `Chart.yaml`: Information about the chart.
- `values.yaml`: Default configuration values.
- `templates/deployment.yaml`: Creates a Kubernetes Deployment.
- `templates/service.yaml`: Creates a Kubernetes Service.
- `templates/configmap.yaml`: Stores application environment variables.
- `templates/secret.yaml`: Stores sensitive data (e.g., SECRET_KEY).

## Available Values

| Parameter | Description | Default |
| --------- | ----------- | ------- |
| `replicaCount` | Number of pods to run | `2` |
| `image.repository` | Image repository | `model-guard` |
| `image.tag` | Image tag | `latest` |
| `image.pullPolicy` | Image pull policy | `Never` |
| `service.type` | Kubernetes Service type | `NodePort` |
| `service.port` | Service port | `8080` |
| `service.nodePort` | Service NodePort | `30080` |
| `service.sessionAffinity` | Session affinity (sticky sessions). Keep as `ClientIP` because the rate limit dictionary and SQLite DB are stored locally per-pod. | `ClientIP` |
| `env` | Key-value pairs for environment variables. | (See `values.yaml`) |
| `secrets` | Key-value pairs for secrets. Provide base64 encoded strings. | (See `values.yaml`) |
| `probes` | Configuration for liveness and readiness probes | (See `values.yaml`) |
| `resources` | CPU and memory requests and limits | (See `values.yaml`) |

## Local Minikube Workflow

If you are developing locally with Minikube, the Docker image must be available inside the Minikube runtime because it is large (~6.28GB) and pulling it from an external registry can fail or time out, resulting in `ErrImageNeverPull`.

1. **Build the Docker Image**:
   Build the image locally on your host machine:
   ```bash
   docker build -t model-guard:latest .
   ```

2. **Load Image into Minikube**:
   Transfer the built image directly into Minikube's Docker daemon:
   ```bash
   minikube image load model-guard:latest
   ```

3. **Install/Upgrade Helm Release**:
   Install the chart, ensuring it uses the local image (`pullPolicy=Never` or `IfNotPresent`):
   ```bash
   helm upgrade --install model-guard ./helm/model-guard --set image.pullPolicy=Never
   ```

4. **Check Pods**:
   ```bash
   kubectl get pods -w
   ```

5. **Check Logs**:
   ```bash
   kubectl logs deploy/model-guard -f
   ```

6. **Verify Health and Readiness**:
   ```bash
   kubectl run --rm -i curl-test --image=curlimages/curl --restart=Never -- http://model-guard:8080/health
   kubectl run --rm -i curl-test --image=curlimages/curl --restart=Never -- http://model-guard:8080/ready
   ```

7. **Access the Service**:
   Get the Minikube IP and NodePort, or use port-forwarding:
   ```bash
   kubectl port-forward service/model-guard 8080:8080
   ```

8. **Troubleshoot ErrImageNeverPull**:
   If pods are stuck in `ErrImageNeverPull`, verify the image is loaded into Minikube by running `minikube image ls`. Ensure the tag matches `values.yaml` exactly.

9. **Troubleshoot CrashLoopBackOff**:
   If pods are in `CrashLoopBackOff`, check logs (`kubectl logs <pod-name>`) or events (`kubectl describe pod <pod-name>`). Common causes include mismatched ports (e.g., Gunicorn bound to 5000 while probes expect 8080) or OOMKills.

10. **Remove the Deployment**:
    ```bash
    helm uninstall model-guard
    ```

## Installation

To install the chart with the release name `my-model-guard`:

```bash
helm install my-model-guard ./helm/model-guard
```

To provide custom values during installation:

```bash
helm install my-model-guard ./helm/model-guard -f my-custom-values.yaml
```

*Important:* You should override `secrets.SECRET_KEY` in production with a securely generated, base64-encoded key.

## Upgrade

To upgrade the release (e.g., after changing configuration or updating the image tag):

```bash
helm upgrade my-model-guard ./helm/model-guard
```

## Rollback

If an upgrade causes issues, you can roll back to a previous revision.
First, check the history:
```bash
helm history my-model-guard
```
Then rollback (e.g., to revision 1):
```bash
helm rollback my-model-guard 1
```

## Uninstall

To uninstall/delete the `my-model-guard` release:

```bash
helm uninstall my-model-guard
```
This removes all the Kubernetes components associated with the chart and deletes the release.
