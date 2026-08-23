# Model Guard CI/CD Pipeline

Model Guard uses a declarative Jenkins pipeline (`Jenkinsfile`) for continuous integration. The pipeline performs linting, unit/integration testing, Docker image building, and container validation.

## Prerequisites

To run this pipeline, your Jenkins server must have the following:

### 1. Required Plugins
- **Pipeline Plugin**: To execute declarative `Jenkinsfile`.
- **Git Plugin**: To check out source code.
- **Docker Pipeline Plugin**: To build and run Docker containers inside the pipeline.

### 2. Jenkins Agent Requirements
The Jenkins agent running this pipeline must have:
- **Python 3.13+** installed and available in the PATH.
- **Docker** installed, and the `jenkins` user must have permissions to run Docker commands (e.g., added to the `docker` group).
- **curl** installed for container health validation.

### 3. Credentials
Currently, the pipeline does not push to a Docker registry or deploy to a cluster, so **no special credentials** (like Docker Hub credentials or Kubernetes config) are required.

## Pipeline Stages

1. **Checkout**: Pulls the latest code from the repository.
2. **Setup Python Environment**: Creates a virtual environment and installs dependencies from `requirements.txt`.
3. **Linting**: Runs `flake8` to enforce code quality and catch syntax/logic errors. Fails if errors are found.
4. **Automated Tests**: Runs the `pytest` test suite with coverage reporting. Fails if any test fails.
5. **Build Docker Image**: Builds the `model-guard:latest` container image.
6. **Validate Container**: Spins up the container and probes the `/health` and `/ready` endpoints to ensure it starts properly.
7. **Post Actions**: Cleans up the test container whether the pipeline succeeds or fails.

## How to Set Up in Jenkins

1. Go to your Jenkins Dashboard.
2. Click **New Item**.
3. Enter a name (e.g., `ModelGuard-CI`), select **Pipeline**, and click **OK**.
4. Scroll down to the **Pipeline** section.
5. In the **Definition** dropdown, select **Pipeline script from SCM**.
6. Set **SCM** to **Git** and enter your repository URL.
7. Set **Script Path** to `Jenkinsfile` (this is the default).
8. Click **Save**.
9. Click **Build Now** to run the pipeline.
