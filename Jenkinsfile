pipeline {
    agent any

    options {
        timestamps()
        disableConcurrentBuilds()
    }

    // Jenkins runs locally (no public URL for GitHub webhooks), so poll the repo every 2 minutes
    triggers {
        pollSCM('H/2 * * * *')
    }

    environment {
        IMAGE = 'fsd'
    }

    stages {
        stage('Build & Test') {
            steps {
                // Runs the Maven build + unit tests inside the Dockerfile's "build" stage
                sh 'docker build --target build -t ${IMAGE}-build:${BUILD_NUMBER} .'
            }
        }

        stage('Package Image') {
            steps {
                sh 'docker build -t ${IMAGE}:${BUILD_NUMBER} -t ${IMAGE}:latest .'
            }
        }

        stage('Smoke Test (run container)') {
            steps {
                // Non-interactive run: generate synthetic packets, then benchmark them
                sh '''
                  docker run --rm --entrypoint sh ${IMAGE}:${BUILD_NUMBER} -c \
                    "benchmark generate 50000 /tmp/t.pcap && benchmark bench /tmp/t.pcap --workers 2 --runs 1"
                '''
            }
        }
    }

    post {
        success { echo "Built image ${IMAGE}:${BUILD_NUMBER}" }
        failure { echo 'Pipeline failed - check the stage logs above' }
        always  { sh 'docker image prune -f || true' }
    }
}