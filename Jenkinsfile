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
        stage('Check Docker') {
            steps {
                sh 'docker --version'
            }
        }

        stage('Build & Test') {
            steps {
                // Maven build + unit tests run inside the Dockerfile's "build" stage
                sh 'docker build --target build -t ${IMAGE}-build:${BUILD_NUMBER} .'
            }
        }

        stage('Package Image') {
            steps {
                sh 'docker build -t ${IMAGE}:${BUILD_NUMBER} -t ${IMAGE}:latest .'
            }
        }

        stage('DPI Self-test') {
            steps {
                // The project's own 54 built-in checks
                sh 'docker run --rm ${IMAGE}:${BUILD_NUMBER} selftest'
            }
        }

        stage('Blocklist Test (leetcode)') {
            steps {
                // Replays a tiny capture that contains DNS lookups for leetcode.com and
                // fails the build if the blocklist does NOT raise a DOMAIN_BLOCKLIST alert
                sh '''
                  docker run --rm --entrypoint sh ${IMAGE}:${BUILD_NUMBER} -c \
                    "dpi analyze /app/testdata/leetcode-test.pcap --rules /app/rules.example.txt --workers 1 --alerts /tmp/a.csv && grep DOMAIN_BLOCKLIST /tmp/a.csv | grep -q leetcode.com"
                '''
            }
        }

        stage('Multi-thread == Single-thread') {
            steps {
                // Generates synthetic traffic and proves both engines give identical results
                sh '''
                  docker run --rm --entrypoint sh ${IMAGE}:${BUILD_NUMBER} -c \
                    "benchmark generate 50000 /tmp/p.pcap --domains && dpi verify /tmp/p.pcap --rules /app/rules.example.txt --workers 2 | tee /tmp/v.txt && grep -q PASS /tmp/v.txt"
                '''
            }
        }
    }

    post {
        success { echo "Built and tested image ${IMAGE}:${BUILD_NUMBER}" }
        failure { echo 'Pipeline failed - check the stage logs above' }
        always  { sh 'docker image prune -f || true' }
    }
}