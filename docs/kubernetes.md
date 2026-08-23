# Kubernetes Deployment Guide

This guide explains how to deploy, manage, and scale the Model Guard application on Kubernetes.

## Architecture

Model Guard is deployed as a set of Kubernetes resources:

1. **Deployment (`deployment.yaml`)**: Manages the pods running the Model Guard application. It is configured for zero-downtime rolling updates (`maxSurge: 1`, `maxUnavailable: 0`).
2. **Service (`service.yaml`)**: Exposes the application. It uses **ClientIP Session Affinity** (`sessionAffinity: ClientIP`) to ensure a specific user's requests are always routed to the same pod. This is critical for the application's in-memory rate-limiting and threat tracking to function properly when scaling across multiple replicas without a centralized Redis instance.
3. **ConfigMap (`configmap.yaml`)**: Stores non-sensitive environment variables (`APP_ENV`, `LOG_LEVEL`, `FLASK_PORT`, `DATABASE_PATH`).
4. **Secret (`secret.yaml`)**: Stores sensitive variables like the Flask `SECRET_KEY` in base64 encoding.

### Concurrency and State Handling
Model Guard inherently uses in-memory dictionaries and local SQLite for state. The combination of **Session Affinity (Sticky Sessions)** and **per-pod ephemeral Volumes** ensures that a single user's session remains consistent against a single pod's local memory and database, satisfying multi-replica constraints without rewriting the application architecture.

## 1. Creating the Deployment

Ensure you have a Kubernetes cluster running (e.g., Docker Desktop, minikube, or kind) and `kubectl` configured.

Apply the manifests in the following order:

```bash
# Apply ConfigMap and Secret
kubectl apply -f k8s/configmap.yaml
kubectl apply -f k8s/secret.yaml

# Apply Deployment and Service
kubectl apply -f k8s/deployment.yaml
kubectl apply -f k8s/service.yaml
```

## 2. Inspecting Resources

### Inspect Pods
To check if your pods are running and healthy:
```bash
kubectl get pods
```
You should see 2 pods in the `Running` state with `1/1` ready.

To see detailed information about a specific pod (useful for troubleshooting):
```bash
kubectl describe pod <pod-name>
```

### Inspect Services
To check the status of the Service and find its NodePort:
```bash
kubectl get svc model-guard-service
```
By default, it will be exposed on port `30080` of your cluster nodes.

## 3. Viewing Logs

To view the application logs for a specific pod:
```bash
kubectl logs <pod-name>
```

To tail the logs continuously:
```bash
kubectl logs -f <pod-name>
```

To view logs across all replicas simultaneously, you can use label selectors:
```bash
kubectl logs -l app=model-guard -f
```

## 4. Scaling Replicas

You can dynamically scale the application up or down without modifying the YAML files:

```bash
kubectl scale deployment model-guard --replicas=4
```
Wait a few moments and run `kubectl get pods` to see the new replicas spinning up. Because of the readiness probe, Kubernetes will wait until the machine learning models are fully loaded in the new pods before sending them traffic.

## 5. Performing a Rolling Update

When you build a new version of the Docker image (e.g., `model-guard:v2`), you can deploy it using a rolling update. The deployment is configured with `maxUnavailable: 0`, meaning Kubernetes will start new pods and wait for them to become `Ready` before terminating the old ones, ensuring zero downtime.

To trigger an update:
```bash
kubectl set image deployment/model-guard model-guard=model-guard:v2
```

To monitor the rollout progress:
```bash
kubectl rollout status deployment/model-guard
```

## 6. Troubleshooting Failed Pods

If a pod crashes or fails to start, follow these steps:

1. **Check Pod Status**: 
   ```bash
   kubectl get pods
   ```
   Look for statuses like `CrashLoopBackOff` or `Error`.

2. **Describe the Pod**:
   ```bash
   kubectl describe pod <pod-name>
   ```
   Look at the "Events" section at the bottom. This will tell you if it's failing liveness/readiness probes, or if there's an image pull error.

3. **Check Logs**:
   ```bash
   kubectl logs <pod-name>
   ```
   If the container crashed before starting, check previous logs:
   ```bash
   kubectl logs <pod-name> --previous
   ```

4. **Test the Probes Locally**:
   If health checks are failing, port-forward to a pod to test manually:
   ```bash
   kubectl port-forward pod/<pod-name> 8080:8080
   curl http://localhost:8080/health
   curl http://localhost:8080/ready
   ```
