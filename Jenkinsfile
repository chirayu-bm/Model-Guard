pipeline {
    agent any

    environment {
        PYTHONIOENCODING = 'utf-8'
        IMAGE_NAME = 'model-guard'
        // Use Jenkins BUILD_ID for reproducible tags. 
        // If outside Jenkins, default to latest.
        IMAGE_TAG = "${env.BUILD_ID ?: 'latest'}"
        FULL_IMAGE = "${IMAGE_NAME}:${IMAGE_TAG}"
    }

    stages {
        stage('Checkout') {
            steps {
                checkout scm
            }
        }

        stage('Setup Python Environment') {
            steps {
                sh '''
                python -m venv venv
                . venv/bin/activate
                pip install --upgrade pip
                pip install -r requirements.txt
                '''
            }
        }

        stage('Linting') {
            steps {
                sh '''
                . venv/bin/activate
                flake8 .
                '''
            }
        }

        stage('Automated Tests') {
            steps {
                // CI automatically fails if pytest returns non-zero
                sh '''
                . venv/bin/activate
                pytest --cov=modules --cov=app --cov-report=xml
                '''
            }
        }

        stage('Build Docker Image') {
            steps {
                // Build with reproducible tag
                sh "docker build -t ${FULL_IMAGE} ."
            }
        }

        stage('Validate Container') {
            steps {
                // Run container in background and wait for it to be ready
                sh """
                docker run -d --name model-guard-test -p 8080:8080 ${FULL_IMAGE}
                sleep 10
                """

                // Check health and readiness endpoints
                sh '''
                curl -sSf http://localhost:8080/health || exit 1
                curl -sSf http://localhost:8080/ready || exit 1
                '''
            }
        }
        
        stage('Deploy to Kubernetes') {
            steps {
                // We use `--wait` and `--timeout` to ensure the pipeline halts and fails
                // if the pods crashloop or fail their readiness probes.
                sh """
                helm upgrade --install model-guard ./helm/model-guard \\
                  --set image.repository=${IMAGE_NAME} \\
                  --set image.tag=${IMAGE_TAG} \\
                  --wait --timeout 3m
                """
            }
        }
    }

    post {
        always {
            // Clean up running validation container if it exists
            sh '''
            docker stop model-guard-test || true
            docker rm model-guard-test || true
            '''
        }
        success {
            echo 'Pipeline completed successfully. Application deployed to Kubernetes!'
        }
        failure {
            echo 'Pipeline failed. Check Jenkins logs and `kubectl get pods` / `kubectl describe pods` for diagnostic information.'
        }
    }
}
