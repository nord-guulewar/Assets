#!/bin/bash

# Advanced SecOps Tools Deployment Script
# This script deploys all 5 security tools with their backends

set -e

echo "🚀 Starting Advanced SecOps Tools Deployment"
echo "=============================================="

# Check if Docker and Docker Compose are installed
if ! command -v docker &> /dev/null; then
    echo "❌ Docker is not installed. Please install Docker first."
    exit 1
fi

if ! command -v docker-compose &> /dev/null; then
    echo "❌ Docker Compose is not installed. Please install Docker Compose first."
    exit 1
fi

echo "✅ Docker and Docker Compose are installed"

# Build and start all services
echo "🏗️  Building and starting services..."
docker-compose up --build -d

echo "⏳ Waiting for services to start..."
sleep 10

# Check if services are running
echo "🔍 Checking service health..."

check_service() {
    local service=$1
    local url=$2
    local name=$3

    if curl -f -s "$url" > /dev/null 2>&1; then
        echo "✅ $name is running"
    else
        echo "❌ $name failed to start"
        return 1
    fi
}

# Check each service
check_service "network-scanner" "http://localhost/api/scan" "Network Scanner"
check_service "log-analyzer" "http://localhost/api/analyze-log" "Log Analyzer"
check_service "password-analyzer" "http://localhost/api/analyze-password" "Password Analyzer"
check_service "ssl-checker" "http://localhost/api/check-ssl" "SSL Checker"
check_service "file-integrity-monitor" "http://localhost/api/monitor-integrity" "File Integrity Monitor"

echo ""
echo "🎉 Deployment Complete!"
echo "=========================="
echo ""
echo "Your advanced security tools are now running:"
echo ""
echo "🌐 Frontend:           http://localhost"
echo "🧭 Network Scanner:    http://localhost/network-scanner.html"
echo "🧾 Log Analyzer:       http://localhost/log-analyzer.html"
echo "🔐 Password Analyzer:  http://localhost/password-analyzer.html"
echo "🔒 SSL Checker:        http://localhost/ssl-checker.html"
echo "🧱 File Integrity:     http://localhost/file-integrity-monitor.html"
echo ""
echo "API Endpoints:"
echo "🔗 Network scan API:       http://localhost/api/scan"
echo "🔗 Log analysis API:       http://localhost/api/analyze-log"
echo "🔗 Password analysis API:  http://localhost/api/analyze-password"
echo "🔗 SSL checker API:        http://localhost/api/check-ssl"
echo "🔗 File integrity API:     http://localhost/api/monitor-integrity"
echo ""
echo "To stop all services: docker-compose down"
echo "To view logs: docker-compose logs -f [service-name]"
echo ""
echo "Happy securing! 🛡️"